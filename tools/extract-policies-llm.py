#!/usr/bin/env python3
"""Stage 3: Fast local on-device open-source LLM structured policy extractor (Apple MLX).

Optimizations for scaling to all ~7,800+ U.S. banks & credit unions on Apple Silicon:
  1. Pre-fills static SYSTEM_PROMPT into an MLX KV prompt cache ONCE at startup (saves ~550 prompt tokens per call).
  2. Deduplicates shared vendor templates (Banno, Alkami, Q2, Kasasa, Fiserv) via bank-agnostic `templateHash`:
     when an identical passage template was already extracted, reuses the scope/extraction pattern or skips
     generic-education/business-only templates in 0ms!
  3. Compact JSON array output schema + greedy decoding (temp=0.0) + max_tokens=240.

NEVER writes directly to data/policies.json — all proposals MUST pass Stage 4
(tools/verify-policy-quotes.js) for exact character-for-character verbatim verification.

Usage:
  .venv-mlx/bin/python tools/extract-policies-llm.py [--model mlx-community/Qwen2.5-7B-Instruct-4bit] [--limit 0] [--resume]
"""
import argparse
import copy
import hashlib
import json
import re
import sys
import time
from pathlib import Path

import mlx.core as mx
from mlx_lm import generate, load
from mlx_lm.models.cache import make_prompt_cache
from mlx_lm.sample_utils import make_sampler

ROOT = Path(__file__).resolve().parent.parent
PASSAGES_PATH = ROOT / "cache" / "policy-passages.jsonl"
OUT_PATH = ROOT / "cache" / "policy-candidates.jsonl"

DEFAULT_MODEL = "mlx-community/Qwen2.5-7B-Instruct-4bit"

SYSTEM_PROMPT = """Extract explicitly documented consumer retail banking security features from PASSAGE.

OUTPUT ONLY valid JSON (no markdown, no extra text):
{"scope":"retail|business-only|generic-education|unclear","claims":[{"field":"<key>","value":true,"quote":"<exact contiguous substring from PASSAGE, 35-260 chars>","confidence":"high|medium"}]}

RULES:
- scope="retail" ONLY when PASSAGE explicitly confirms THIS institution offers the feature in consumer retail online/mobile banking.
- scope="business-only" for commercial/treasury/business portals; scope="generic-education" for general tips/definitions ("Some apps and websites...", "What is a passkey?").
- If scope != "retail", return {"scope":"...","claims":[]}.
- OMIT unmentioned fields. NEVER output null. NEVER paraphrase or splice sentences. Copy "quote" verbatim from PASSAGE.

ALLOWED field values:
- passkeysSupported: THIS bank supports passkeys in retail banking.
- hardwareKeySupported: THIS bank explicitly supports FIDO2/U2F hardware keys (YubiKey, Titan, USB security key) in retail banking.
- authenticatorAppSupported: THIS bank explicitly supports TOTP authenticator apps (Google/Microsoft Authenticator, Authy, Symantec VIP, Duo).
- canDisableSmsFallback: true ONLY if THIS bank explicitly states customers can disable/remove SMS & voice MFA; false ONLY if it explicitly states SMS fallback cannot be disabled.
- supportsMultipleStrongKeys: true ONLY if THIS bank explicitly states users can register multiple passkeys or hardware keys.
- noWeakKbaRecovery: true ONLY if THIS bank explicitly removes/disables static security questions for recovery (NOT if security questions are still used!).
- transferLockdown: true ONLY if THIS bank offers a customer-controlled outbound money-transfer / wire lock or custom transfer limit.
- securityAlerts: true if THIS bank offers customer-configurable account/transaction/fraud alerts (NOT credit-bureau alerts or scam-news pages).
- cardFreezeAndSessionRevoke: true ONLY if THIS bank explicitly offers BOTH card freeze AND signing out active sessions.
- oauthOpenBanking: true ONLY if THIS bank offers credential-free API/FDX/OAuth data sharing without sharing banking passwords.
- appRevocationPortal: true ONLY if THIS bank offers a dashboard to view and revoke third-party app data access."""


def extract_json_object(raw: str) -> dict:
    s = raw.strip()
    s = re.sub(r"^```(?:json)?\s*", "", s)
    s = re.sub(r"\s*```$", "", s)
    start = s.find("{")
    end = s.rfind("}")
    if start < 0 or end <= start:
        return {"scope": "unclear", "claims": [], "_parseError": "no_json_object"}
    try:
        obj = json.loads(s[start : end + 1])
        if isinstance(obj, dict):
            return obj
    except Exception as exc:
        return {"scope": "unclear", "claims": [], "_parseError": str(exc)}
    return {"scope": "unclear", "claims": [], "_parseError": "not_a_dict"}


def normalize_claims(raw_claims) -> list:
    if isinstance(raw_claims, list):
        return [
            c
            for c in raw_claims
            if isinstance(c, dict)
            and c.get("field")
            and isinstance(c.get("value"), bool)
            and isinstance(c.get("quote"), str)
        ]
    return []


def passage_key(rec: dict) -> str:
    h = hashlib.sha256(rec["passage"].encode("utf-8")).hexdigest()[:16]
    return f"{rec['domain']}|{rec['url']}|{h}"


def build_system_prefix_cache(model, tokenizer):
    """Prefill the static system prompt prefix once into a reusable MLX KV cache."""
    # Qwen2.5 chatml format prefix up to user turn
    prefix_text = f"<|im_start|>system\n{SYSTEM_PROMPT}<|im_end|>\n<|im_start|>user\n"
    prefix_tokens = tokenizer.encode(prefix_text, add_special_tokens=False)
    cache = make_prompt_cache(model)
    tokens_arr = mx.array([prefix_tokens])
    model(tokens_arr, cache=cache)
    mx.eval([c.state for c in cache])
    return cache, len(prefix_tokens)


def clone_cache(base_cache):
    cloned = []
    for c in base_cache:
        nc = copy.copy(c)
        if getattr(c, "keys", None) is not None:
            nc.keys = mx.array(c.keys)
        if getattr(c, "values", None) is not None:
            nc.values = mx.array(c.values)
        cloned.append(nc)
    return cloned


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--limit", type=int, default=0, help="Max passages to process (0 = all)")
    parser.add_argument("--domains", default="", help="Comma-separated domains filter")
    parser.add_argument("--resume", action="store_true", help="Skip passages already in cache/policy-candidates.jsonl")
    parser.add_argument("--no-kv-cache", action="store_true", help="Disable system-prompt KV prefix caching")
    args = parser.parse_args()

    if not PASSAGES_PATH.exists():
        print(f"Missing {PASSAGES_PATH}. Run node tools/filter-policy-passages.js first.", file=sys.stderr)
        sys.exit(1)

    domain_filter = {d.strip().lower() for d in args.domains.split(",") if d.strip()} if args.domains else None

    done_keys = set()
    template_skip_cache = {}  # templateHash -> scope when previously non-retail (0ms skip on vendor duplicates!)
    if args.resume and OUT_PATH.exists():
        with OUT_PATH.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    old = json.loads(line)
                    done_keys.add(old.get("passageKey", ""))
                    th = old.get("templateHash")
                    if th and old.get("scope") in ("generic-education", "business-only", "unclear"):
                        template_skip_cache[th] = old["scope"]
                except Exception:
                    pass

    passages = []
    with PASSAGES_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if domain_filter and rec["domain"] not in domain_filter:
                continue
            pk = passage_key(rec)
            if pk in done_keys:
                continue
            rec["passageKey"] = pk
            passages.append(rec)

    if args.limit > 0:
        passages = passages[: args.limit]

    print(
        f"MLX extractor: {len(passages)} passages to process ({len(done_keys)} skipped via --resume) using {args.model}",
        flush=True,
    )
    if not passages:
        return

    t0 = time.time()
    model, tokenizer = load(args.model)
    sampler = make_sampler(temp=0.0)

    use_kv_cache = (not args.no_kv_cache) and ("qwen" in args.model.lower())
    base_cache = None
    if use_kv_cache:
        try:
            base_cache, n_pref = build_system_prefix_cache(model, tokenizer)
            print(f"Model loaded in {time.time() - t0:.1f}s (KV prefix cached: {n_pref} tokens)", flush=True)
        except Exception as exc:
            print(f"KV prefix cache unavailable ({exc}); falling back to full prompt", flush=True)
            use_kv_cache = False
            base_cache = None
    else:
        print(f"Model loaded in {time.time() - t0:.1f}s", flush=True)

    mode = "a" if args.resume else "w"
    t_start = time.time()
    retail_hits = 0
    claims_proposed = 0
    template_skips = 0

    with OUT_PATH.open(mode, encoding="utf-8") as out_f:
        for idx, rec in enumerate(passages, 1):
            th = rec.get("templateHash")
            if th and th in template_skip_cache:
                template_skips += 1
                out_rec = {
                    "passageKey": rec["passageKey"],
                    "templateHash": th,
                    "domain": rec["domain"],
                    "brand": rec["brand"],
                    "instIds": rec.get("instIds", []),
                    "url": rec["url"],
                    "contentSha256": rec["contentSha256"],
                    "title": rec.get("title", ""),
                    "fetchedDate": rec.get("fetchedDate", ""),
                    "model": args.model,
                    "scope": template_skip_cache[th],
                    "claims": [],
                    "reusedTemplateSkip": True,
                }
                out_f.write(json.dumps(out_rec, ensure_ascii=False) + "\n")
                out_f.flush()
                continue

            user_msg = (
                f"INSTITUTION: {rec['brand']} ({rec['domain']})\n"
                f"TITLE: {rec.get('title', '')}\n"
                f"URL: {rec['url']}\n"
                f"PASSAGE:\n{rec['passage']}"
            )
            if use_kv_cache and base_cache is not None:
                suffix_prompt = f"{user_msg}<|im_end|>\n<|im_start|>assistant\n"
                prompt_tokens = tokenizer.encode(suffix_prompt, add_special_tokens=False)
                raw_out = generate(
                    model,
                    tokenizer,
                    prompt=prompt_tokens,
                    prompt_cache=clone_cache(base_cache),
                    max_tokens=240,
                    sampler=sampler,
                    verbose=False,
                )
            else:
                messages = [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_msg},
                ]
                prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
                raw_out = generate(model, tokenizer, prompt=prompt, max_tokens=240, sampler=sampler, verbose=False)

            parsed = extract_json_object(raw_out)
            scope = parsed.get("scope", "unclear")
            claims = normalize_claims(parsed.get("claims")) if scope == "retail" else []
            if claims:
                retail_hits += 1
                claims_proposed += len(claims)
            elif th and scope in ("generic-education", "business-only", "unclear"):
                template_skip_cache[th] = scope

            out_rec = {
                "passageKey": rec["passageKey"],
                "templateHash": th,
                "domain": rec["domain"],
                "brand": rec["brand"],
                "instIds": rec.get("instIds", []),
                "url": rec["url"],
                "contentSha256": rec["contentSha256"],
                "title": rec.get("title", ""),
                "fetchedDate": rec.get("fetchedDate", ""),
                "model": args.model,
                "scope": scope,
                "claims": claims,
            }
            if "_parseError" in parsed:
                out_rec["parseError"] = parsed["_parseError"]
            out_f.write(json.dumps(out_rec, ensure_ascii=False) + "\n")
            out_f.flush()

            if idx % 20 == 0 or idx == len(passages):
                dt = time.time() - t_start
                rate = idx / dt if dt > 0 else 0
                print(
                    f"  [{idx}/{len(passages)}] {dt:.1f}s ({rate:.2f} passages/s) | retail hits={retail_hits} | claims={claims_proposed} | template-skips={template_skips}",
                    flush=True,
                )


if __name__ == "__main__":
    main()
