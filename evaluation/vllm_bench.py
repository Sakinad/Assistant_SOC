#!/usr/bin/env python3
"""Mesure un serveur vLLM (API compatible OpenAI) : TTFT, latence, debit et qualite, selon la concurrence (semaine 7).

Le script envoie des alertes SOC au serveur (reponses en flux) pour plusieurs niveaux de concurrence
(nombre de requetes simultanees) et mesure :
  - TTFT : delai avant le 1er token recu (p50 et p95)
  - latence totale par requete (moyenne, p50, p95)
  - debit : tokens generes par seconde (tous les clients ensemble) et alertes traitees par seconde
  - qualite : categorie et technique MITRE correctes, format JSON valide (controle que le serveur donne les memes resultats)
  - metriques du cache de prefixes lues sur /metrics du serveur

Exemples :
  python vllm_bench.py --url http://127.0.0.1:8000 --model soc-lora16 --tag lora16_default_cache_on
  python vllm_bench.py --url http://127.0.0.1:8000 --model soc-lora16 --long-prefix --tag lora16_longprefix_cache_on
  python vllm_bench.py --unique --tag lora16_unique_default_cache_on     (alertes toutes differentes)
  python vllm_bench.py --selftest          (test du script avec un faux serveur, sans GPU)

Ecrit results/vllm_<tag>.json
"""
import argparse
import asyncio
import json
import statistics
import time
from datetime import datetime
from pathlib import Path

from evaluate import SYSTEM_PROMPT, alert_prompt, load_alerts, parse_alert

HERE = Path(__file__).resolve().parent

# Consignes longues et identiques pour toutes les requetes : simule un agent avec un long prompt systeme.
LONG_PREFIX = (
    "SOC triage playbook. Read every alert carefully before answering. Base every statement only on facts present "
    "in the alert text. Never invent IP addresses, host names, user names or CVE identifiers. If the alert describes "
    "routine, authorized or scheduled activity, classify it as benign. Repeated failed authentication from a single "
    "source suggests brute force; a success after many failures raises the severity. Connections to many different "
    "ports or hosts in a short time suggest scanning. Malicious SQL fragments in web requests suggest SQL injection; "
    "a successful response or a bypassed login raises the severity. Messages with lookalike domains, urgent requests "
    "for credentials or payments, and unexpected macro attachments suggest phishing. Mass renaming or encryption of "
    "files and ransom notes indicate ransomware and are always critical. Large or unusual outbound transfers, DNS "
    "tunneling and uploads to personal storage suggest data exfiltration. Unexpected elevation to root, SYSTEM or "
    "administrator rights suggests privilege escalation. Severity levels are low, medium, high and critical. Use "
    "critical only when compromise or destructive impact is confirmed. Use the MITRE ATT&CK technique identifier that "
    "best matches the observed behavior and write none for benign activity. Keep the explanation to one short "
    "sentence. Answer only with the requested JSON object and no other text. Do not repeat the alert text. "
    "Do not add comments, markdown or code fences around the JSON object."
)


def variants(records, args, counter):
    """Mode --unique : chaque requete recoit une reference differente EN DEBUT d'alerte, ce qui empeche le cache
    de reutiliser autre chose que les consignes communes (comme avec des alertes reelles toutes differentes)."""
    if not args.unique:
        return records
    return [{**r, "alert": f"[ref {counter + i:05d}] {r['alert']}"} for i, r in enumerate(records)]


def pct(values, q):
    s = sorted(values)
    return s[min(len(s) - 1, int(round(q * (len(s) - 1))))]


async def one_request(session, url, model, text, long_prefix, max_tokens):
    system = SYSTEM_PROMPT + ("\n\n" + LONG_PREFIX if long_prefix else "")
    payload = {"model": model, "temperature": 0, "max_tokens": max_tokens, "stream": True,
               "stream_options": {"include_usage": True},
               "messages": [{"role": "system", "content": system}, {"role": "user", "content": alert_prompt(text)}]}
    t0 = time.perf_counter()
    ttft, parts, usage = None, [], None
    async with session.post(url + "/v1/chat/completions", json=payload) as r:
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status} : {(await r.text())[:300]}")
        async for raw in r.content:
            line = raw.decode("utf-8").strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            obj = json.loads(data)
            if obj.get("usage"):
                usage = obj["usage"]
            for ch in obj.get("choices", []):
                piece = (ch.get("delta") or {}).get("content")
                if piece:
                    if ttft is None:
                        ttft = time.perf_counter() - t0
                    parts.append(piece)
    latency = time.perf_counter() - t0
    return {"ttft_s": ttft if ttft is not None else latency, "latency_s": latency,
            "completion_tokens": usage["completion_tokens"] if usage else len(parts),
            "prompt_tokens": usage.get("prompt_tokens") if usage else None, "text": "".join(parts)}


async def run_level(session, args, records, concurrency):
    sem = asyncio.Semaphore(concurrency)

    async def guarded(rec):
        async with sem:
            return await one_request(session, args.url, args.model, rec["alert"], args.long_prefix, args.max_tokens)

    t0 = time.perf_counter()
    results = await asyncio.gather(*(guarded(r) for r in records), return_exceptions=True)
    wall = time.perf_counter() - t0
    ok = [r for r in results if isinstance(r, dict)]
    errors = [str(r) for r in results if not isinstance(r, dict)]
    return ok, errors, wall


async def main_async(args):
    import aiohttp
    alerts = []
    for fname in ("alerts_cyber.jsonl", "alerts_soc_logs.jsonl"):
        p = args.data_dir / fname
        if p.exists():
            alerts += load_alerts(p)
    if not alerts:
        raise SystemExit("aucun fichier d'alertes trouve dans " + str(args.data_dir))
    records = [alerts[i % len(alerts)] for i in range(args.n)]

    timeout = aiohttp.ClientTimeout(total=1800)
    out = {"tag": args.tag, "date": datetime.now().isoformat(timespec="seconds"), "url": args.url,
           "model": args.model, "long_prefix": args.long_prefix, "unique": args.unique, "n_requests": args.n,
           "max_tokens": args.max_tokens, "levels": {}, "quality": {}, "prefix_cache_metrics": []}
    async with aiohttp.ClientSession(timeout=timeout) as session:
        counter = 0
        for rec in variants(records[:4], args, counter):  # echauffement (non mesure)
            await one_request(session, args.url, args.model, rec["alert"], args.long_prefix, args.max_tokens)
        counter += 4
        quality_done = False
        for c in args.levels:
            level_records = variants(records, args, counter)
            counter += len(records)
            ok, errors, wall = await run_level(session, args, level_records, c)
            if not ok:
                raise SystemExit(f"toutes les requetes ont echoue : {errors[:2]}")
            ttft = [r["ttft_s"] for r in ok]
            lat = [r["latency_s"] for r in ok]
            toks = sum(r["completion_tokens"] for r in ok)
            out["levels"][str(c)] = {
                "ok": len(ok), "errors": len(errors), "wall_s": round(wall, 2),
                "ttft_p50_s": round(pct(ttft, 0.5), 3), "ttft_p95_s": round(pct(ttft, 0.95), 3),
                "latency_mean_s": round(statistics.mean(lat), 3), "latency_p50_s": round(pct(lat, 0.5), 3),
                "latency_p95_s": round(pct(lat, 0.95), 3),
                "tokens_per_s_total": round(toks / wall, 1), "alerts_per_s": round(len(ok) / wall, 2),
                "tokens_per_s_per_request": round(statistics.mean(r["completion_tokens"] / r["latency_s"] for r in ok), 1),
                "prompt_tokens": ok[0]["prompt_tokens"]}
            print(f"concurrence {c:>2} : TTFT p50 {out['levels'][str(c)]['ttft_p50_s']} s, p95 {out['levels'][str(c)]['ttft_p95_s']} s"
                  f" | latence moy. {out['levels'][str(c)]['latency_mean_s']} s | {out['levels'][str(c)]['tokens_per_s_total']} tokens/s au total"
                  f" | {out['levels'][str(c)]['alerts_per_s']} alertes/s | erreurs {len(errors)}")
            if not quality_done:  # qualite sur le 1er niveau (decodage deterministe)
                n = len(ok)
                parsed = [parse_alert(r["text"]) for r in ok]
                recs = records[:len(ok)] if len(ok) == len(records) else records[:n]
                out["quality"] = {
                    "n": n,
                    "category_accuracy": round(sum(p["category"] == g["category"] for p, g in zip(parsed, recs)) / n, 3),
                    "mitre_accuracy": round(sum(p["mitre"].split(".")[0] in g["mitre"] for p, g in zip(parsed, recs)) / n, 3),
                    "invalid_format_rate": round(sum(not p["format_ok"] for p in parsed) / n, 3)}
                quality_done = True
        try:  # metriques du cache de prefixes
            async with session.get(args.url + "/metrics") as r:
                body = await r.text()
            out["prefix_cache_metrics"] = [l.strip() for l in body.splitlines()
                                           if "prefix_cache" in l and not l.startswith("#")][:12]
        except Exception as e:  # le serveur peut ne pas exposer /metrics
            out["prefix_cache_metrics"] = [f"indisponible : {e}"]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    path = args.out_dir / f"vllm_{args.tag}.json"
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    q = out["quality"]
    print(f"qualite (concurrence {args.levels[0]}) : categorie {q['category_accuracy']:.1%}, MITRE {q['mitre_accuracy']:.1%}, "
          f"format invalide {q['invalid_format_rate']:.1%}")
    for line in out["prefix_cache_metrics"]:
        print("cache de prefixes :", line)
    print(f"Resultats ecrits dans {path}")


async def selftest(args):
    """Faux serveur compatible OpenAI (reponses en flux) pour tester ce script sans GPU."""
    from aiohttp import web

    async def chat(request):
        body = await request.json()
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(request)
        text = '{"category": "brute_force", "severity": "high", "mitre": "T1110", "explanation": "Repeated failed logins."}'
        await asyncio.sleep(0.05)
        for i in range(0, len(text), 12):
            chunk = {"choices": [{"delta": {"content": text[i:i + 12]}}]}
            await resp.write(f"data: {json.dumps(chunk)}\n\n".encode())
            await asyncio.sleep(0.01)
        await resp.write(f"data: {json.dumps({'choices': [], 'usage': {'prompt_tokens': 200, 'completion_tokens': 30}})}\n\n".encode())
        await resp.write(b"data: [DONE]\n\n")
        return resp

    async def metrics(request):
        return web.Response(text="# HELP x\nvllm:prefix_cache_queries_total 100\nvllm:prefix_cache_hits_total 40\n")

    app = web.Application()
    app.router.add_post("/v1/chat/completions", chat)
    app.router.add_get("/metrics", metrics)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    args.url, args.model, args.n, args.levels = f"http://127.0.0.1:{port}", "fake", 8, [1, 4]
    try:
        await main_async(args)
    finally:
        await runner.cleanup()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--model", default="soc-lora16", help="nom du modele servi (--served-model-name)")
    ap.add_argument("--tag", default="test")
    ap.add_argument("--levels", nargs="+", type=int, default=[1, 4, 8, 16], help="niveaux de concurrence")
    ap.add_argument("--n", type=int, default=32, help="nombre de requetes par niveau")
    ap.add_argument("--max-tokens", type=int, default=150)
    ap.add_argument("--long-prefix", action="store_true", help="ajoute de longues consignes communes (test du cache de prefixes)")
    ap.add_argument("--unique", action="store_true",
                    help="rend chaque requete differente des le debut de l'alerte (evite que le cache serve des alertes deja vues)")
    ap.add_argument("--selftest", action="store_true", help="faux serveur local, sans GPU")
    ap.add_argument("--data-dir", type=Path, default=HERE / "data")
    ap.add_argument("--out-dir", type=Path, default=HERE.parent / "results")
    args = ap.parse_args()
    asyncio.run(selftest(args) if args.selftest else main_async(args))


if __name__ == "__main__":
    main()
