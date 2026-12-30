#!/usr/bin/env python3
"""Smoke test of the local policy extraction pipeline (lab rule 26), on the versions in requirements-mlx.txt.

The workflow a person runs: filter the saved bank pages into passages, have the local model read each one, then
keep only the claims whose quote is on the page word for word. This runs the three real tools, copied to a temporary
folder with invented banks (*.example), so it can never touch data/policies.json or the real cache.

Real:   tools/filter-policy-passages.js, tools/extract-policies-llm.py (its own main()), tools/verify-policy-quotes.js,
        and transformers, tokenizers, mlx and mlx-lm: loading a model folder, the chat template, encoding and
        decoding, the prompt cache, and a few generated tokens.
Faked:  the model's answers. A tiny model with random weights stands in for the multi-GB Qwen2.5-7B; it generates a
        few meaningless tokens, then the scripted answer below is handed to the tool as if the model had written it.
So it does NOT cover: how well the real model reads a page, its real tokenizer files and weights, Apple's GPU (Metal)
when run on Linux, or fetching pages.

test/fixtures/tiny-qwen/tokenizer.json is a small tokenizer built the way Qwen2.5's is. It and expected-tokens.json are
committed, so a new version of tokenizers must still read an older file and give the same tokens. Remake them
(only if the test's text must change) with --remake-tokenizer.

Usage: python test/extract-smoke.py   (needs the packages in requirements-mlx.txt, and node 22+ on the PATH)
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

os.environ["HF_HUB_OFFLINE"] = "1"  # nothing here may download a model

REPO = Path(__file__).resolve().parent.parent
FIXTURE = REPO / "test" / "fixtures" / "tiny-qwen"
TOOLS = ("filter-policy-passages.js", "extract-policies-llm.py", "verify-policy-quotes.js")

CHAT_TEMPLATE = (
    "{% for m in messages %}{{ '<|im_start|>' + m['role'] + '\\n' + m['content'] + '<|im_end|>\\n' }}{% endfor %}"
    "{% if add_generation_prompt %}{{ '<|im_start|>assistant\\n' }}{% endif %}"
)
SAMPLE = "<|im_start|>user\nHarbor’s café: you can’t reset 2 passkeys — “ever”.\n\n  • Q&A 🔑<|im_end|>\n"

PASSKEY_QUOTE = "Sign in to Harbor Example Bank online banking with a passkey – you’ll never type a password."
LOCK_QUOTE = "Turn on the outbound transfer lock in Settings to block every wire until you remove it."
TIP = "Security keys are small devices that plug into a computer. {} suggests reading about them before buying one."

# (domain, url, title, page text). All invented.
PAGES = [
    (
        "harbor-bank.example",
        "https://harbor-bank.example/online-banking/sign-in",
        "Signing in",
        f"Welcome to the sign-in help page for our customers.\n{PASSKEY_QUOTE}\n"
        "You can also use an authenticator app such as Authy to get your sign-in codes.",
    ),
    (
        "harbor-bank.example",
        "https://harbor-bank.example/online-banking/transfers",
        "Transfer controls",
        LOCK_QUOTE,
    ),
    ("meadow-cu.example", "https://meadow-cu.example/help/keys", "Keys", TIP.format("Meadow Example Credit Union")),
    ("orchard-cu.example", "https://orchard-cu.example/help/keys", "Keys", TIP.format("Orchard Example Credit Union")),
    (
        "prairie-bank.example",
        "https://prairie-bank.example/help/passkeys",
        "Passkeys",
        "Prairie Example Bank customers can add a passkey from the profile menu of the app.",
    ),
]
BRANDS = {
    "harbor-bank.example": "Harbor Example Bank",
    "meadow-cu.example": "Meadow Example Credit Union",
    "orchard-cu.example": "Orchard Example Credit Union",
    "prairie-bank.example": "Prairie Example Bank",
}


def claim(field, quote, value=True):
    return {"field": field, "value": value, "quote": quote, "confidence": "high"}


# What the "model" answers, by the page address in the prompt.
ANSWERS = {
    # Wrapped in a code fence, with one true quote, one reworded quote and one malformed claim.
    PAGES[0][1]: "```json\n"
    + json.dumps(
        {
            "scope": "retail",
            "claims": [
                claim("passkeysSupported", PASSKEY_QUOTE),
                claim("authenticatorAppSupported", "Customers may use an authenticator app like Authy for sign-in codes."),
                claim("securityAlerts", "You can also use an authenticator app such as Authy", value="yes"),
            ],
        },
        ensure_ascii=False,
    )
    + "\n```",
    PAGES[1][1]: json.dumps({"scope": "retail", "claims": [claim("transferLockdown", LOCK_QUOTE)]}),
    # Orchard's page is the same template, so the tool must reuse this answer and never ask about it.
    PAGES[2][1]: '{"scope":"generic-education","claims":[]}',
    # Cut off mid-answer, as happens at the token limit.
    PAGES[4][1]: '{"scope":"retail","claims":[{"field":"passkeysSupported","value":true,"quote":"Prairie Exa',
}


def load_tool(path):
    spec = importlib.util.spec_from_file_location("extract_policies_llm", path)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


def remake_tokenizer():
    from tokenizers import AddedToken, Regex, Tokenizer, decoders, models, normalizers, pre_tokenizers, trainers

    split = (
        r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}| ?[^\s\p{L}\p{N}]+[\r\n]*"
        r"|\s*[\r\n]+|\s+(?!\S)|\s+"
    )
    tok = Tokenizer(models.BPE())
    tok.normalizer = normalizers.NFC()
    tok.pre_tokenizer = pre_tokenizers.Sequence(
        [
            pre_tokenizers.Split(Regex(split), "isolated"),
            pre_tokenizers.ByteLevel(add_prefix_space=False, trim_offsets=False, use_regex=False),
        ]
    )
    tok.decoder = decoders.ByteLevel(add_prefix_space=False, trim_offsets=False, use_regex=False)
    trainer = trainers.BpeTrainer(
        vocab_size=509, show_progress=False, initial_alphabet=pre_tokenizers.ByteLevel.alphabet()
    )
    tok.train_from_iterator([load_tool(REPO / "tools" / TOOLS[1]).SYSTEM_PROMPT], trainer)
    tok.add_special_tokens(
        [AddedToken(t, normalized=False, special=True) for t in ("<|endoftext|>", "<|im_start|>", "<|im_end|>")]
    )
    FIXTURE.mkdir(parents=True, exist_ok=True)
    tok.save(str(FIXTURE / "tokenizer.json"), pretty=False)
    ids = tok.encode(SAMPLE, add_special_tokens=False).ids
    (FIXTURE / "expected-tokens.json").write_text(json.dumps(ids) + "\n")


def make_model(folder):
    """A Qwen2 model folder like the real one (4-bit, same tokenizer class), with tiny random weights."""
    import mlx.core as mx
    import mlx.nn as nn
    from mlx.utils import tree_flatten
    from mlx_lm.models import qwen2

    folder.mkdir()
    vocab_size = 512
    config = {
        "architectures": ["Qwen2ForCausalLM"],
        "model_type": "qwen2",
        "hidden_size": 64,
        "num_hidden_layers": 1,
        "intermediate_size": 64,
        "num_attention_heads": 2,
        "num_key_value_heads": 1,
        "rms_norm_eps": 1e-06,
        "rope_theta": 1000000.0,
        "max_position_embeddings": 32768,
        "tie_word_embeddings": False,
        "vocab_size": vocab_size,
        "eos_token_id": 511,
        "quantization": {"group_size": 64, "bits": 4},
    }
    mx.random.seed(0)
    model = qwen2.Model(qwen2.ModelArgs.from_dict(config))
    nn.quantize(model, **config["quantization"])
    mx.save_safetensors(
        str(folder / "model.safetensors"), dict(tree_flatten(model.parameters())), metadata={"format": "mlx"}
    )
    (folder / "config.json").write_text(json.dumps(config))
    shutil.copy(FIXTURE / "tokenizer.json", folder)
    (folder / "tokenizer_config.json").write_text(
        json.dumps(
            {
                "tokenizer_class": "Qwen2Tokenizer",
                "eos_token": "<|im_end|>",
                "pad_token": "<|endoftext|>",
                "bos_token": None,
                "unk_token": None,
                "add_prefix_space": False,
                "clean_up_tokenization_spaces": False,
                "model_max_length": 131072,
                "chat_template": CHAT_TEMPLATE,
            }
        )
    )


def make_workspace(root):
    for d in ("tools", "data", "cache"):
        (root / d).mkdir(parents=True)
    for t in TOOLS:
        shutil.copy(REPO / "tools" / t, root / "tools" / t)
    banks = [{"id": f"test-{i}", "domain": d, "brand": b} for i, (d, b) in enumerate(BRANDS.items())]
    (root / "data" / "roster.json").write_text(json.dumps({"banks": banks}))
    (root / "data" / "policies.json").write_text(json.dumps({"byDomain": {}}))
    db = sqlite3.connect(root / "cache" / "policy-corpus.sqlite")
    db.execute(
        "CREATE TABLE pages (url TEXT PRIMARY KEY, domain TEXT, final_url TEXT, content_sha256 TEXT, title TEXT,"
        " clean_text TEXT, fetched_at TEXT)"
    )
    for domain, url, title, text in PAGES:
        sha = hashlib.sha256(text.encode()).hexdigest()
        db.execute("INSERT INTO pages VALUES (?,?,?,?,?,?,?)", (url, domain, url, sha, title, text, "2026-01-02"))
    db.commit()
    db.close()


def node(root, tool, *args):
    r = subprocess.run(["node", str(root / "tools" / tool), *args], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"{tool} failed:\n{r.stdout}\n{r.stderr}"
    return r.stdout


def run_extractor(tool, model_dir, *flags):
    """Run the tool's own main(). Returns what it printed, the tokens it put in the prompt cache, and each
    (prompt tokens, whether the cache was used, tokenizer) given to generate()."""
    calls = []
    prefix = []
    real_generate = tool.generate
    real_build = tool.build_system_prefix_cache

    def build(model, tokenizer):
        def encode(*args, **kwargs):
            prefix[:] = tokenizer.encode(*args, **kwargs)
            return list(prefix)

        return real_build(model, SimpleNamespace(encode=encode))

    def generate(model, tokenizer, prompt, max_tokens, **kwargs):
        ids = tokenizer.encode(prompt, add_special_tokens=False) if isinstance(prompt, str) else prompt
        text = tokenizer.decode(ids)
        # The real mlx-lm generation loop, on the tool's real prompt, cache and sampler; the words are meaningless.
        assert isinstance(real_generate(model, tokenizer, prompt=prompt, max_tokens=3, **kwargs), str)
        calls.append((list(ids), "prompt_cache" in kwargs, tokenizer))
        urls = [u for u in ANSWERS if f"URL: {u}\n" in text]
        assert len(urls) == 1, f"the prompt should name one known page, got {urls}:\n{text}"
        return ANSWERS[urls[0]]

    tool.generate = generate
    tool.build_system_prefix_cache = build
    argv, sys.argv = sys.argv, ["extract-policies-llm.py", "--model", str(model_dir), *flags]
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            tool.main()
    finally:
        sys.argv = argv
        tool.generate = real_generate
        tool.build_system_prefix_cache = real_build
    return out.getvalue(), prefix, calls


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "repo"
        make_workspace(root)
        model_dir = root / "tiny-qwen-random"  # the tool only uses its prompt cache for models named "qwen"
        make_model(model_dir)
        candidates = root / "cache" / "policy-candidates.jsonl"

        node(root, TOOLS[0])
        passages = [json.loads(x) for x in (root / "cache" / "policy-passages.jsonl").read_text().splitlines()]
        assert sorted(p["url"] for p in passages) == sorted(p[1] for p in PAGES), passages
        print("ok  the filter finds a passage on every invented page")

        tool = load_tool(root / "tools" / TOOLS[1])
        out, prefix, cached = run_extractor(tool, model_dir)
        assert "KV prefix cached" in out and "unavailable" not in out, out
        assert all(used for _, used, _ in cached), "the prompt cache was not used"
        rows = {json.loads(x)["url"]: json.loads(x) for x in candidates.read_text().splitlines()}

        tokenizer = cached[0][2]
        expected = json.loads((FIXTURE / "expected-tokens.json").read_text())
        ids = tokenizer.encode(SAMPLE, add_special_tokens=False)
        assert ids == expected, f"the same text gives different tokens than before:\n{ids}\n{expected}"
        assert tokenizer.decode(ids) == SAMPLE, "encoding then decoding changed the text"
        print("ok  text turns into the same tokens as before, and back, word for word")

        out, _, plain = run_extractor(tool, model_dir, "--no-kv-cache")
        assert "KV prefix" not in out and not any(used for _, used, _ in plain), out
        assert len(cached) == len(plain) == 4, (len(cached), len(plain))
        for (suffix, _, _), (full, _, _) in zip(cached, plain):
            assert prefix + suffix == full, "the cached prompt and the chat template's prompt differ"
        print("ok  the cached prompt and the chat template give the model the same prompt")

        again = {json.loads(x)["url"]: json.loads(x) for x in candidates.read_text().splitlines()}
        assert rows == again, "the two ways of prompting gave different results"
        harbor, lock, meadow, orchard, prairie = (rows[p[1]] for p in PAGES)
        assert [c["field"] for c in harbor["claims"]] == ["passkeysSupported", "authenticatorAppSupported"], harbor
        assert harbor["claims"][0]["quote"] == PASSKEY_QUOTE, harbor
        assert lock["claims"][0]["field"] == "transferLockdown", lock
        assert meadow["scope"] == "generic-education" and meadow["claims"] == [], meadow
        assert orchard["scope"] == "generic-education" and orchard["reusedTemplateSkip"], orchard
        assert prairie["claims"] == [] and prairie["parseError"], prairie
        print("ok  answers are read: fenced, malformed, cut-off, general advice and a repeated template")

        out, _, calls = run_extractor(tool, model_dir, "--resume")
        assert "0 passages to process (5 skipped" in out and not calls, out
        print("ok  --resume skips what is already done")

        report = node(root, TOOLS[2], "--apply")
        stats = json.JSONDecoder().raw_decode(report[report.index("{") :])[0]
        want = {"passagesRead": 5, "rejectedScope": 3, "rejectedNotVerbatim": 1, "autoAccepted": 1, "queuedForReview": 1}
        assert {k: v for k, v in stats.items() if v} == want, stats
        saved = json.loads((root / "data" / "policies.json").read_text())["byDomain"]
        assert list(saved) == ["harbor-bank.example"], saved
        claims = saved["harbor-bank.example"]["claims"]
        assert list(claims) == ["passkeysSupported"] and claims["passkeysSupported"]["quote"] == PASSKEY_QUOTE, claims
        queue = json.loads((root / "cache" / "policy-review-queue.json").read_text())["items"]
        assert [q["field"] for q in queue] == ["transferLockdown"], queue
        print("ok  only the word-for-word quote is saved; the reworded one is rejected, the sensitive one waits for review")


if __name__ == "__main__":
    if "--remake-tokenizer" in sys.argv:
        remake_tokenizer()
    else:
        main()
        print("Policy extraction smoke test passed")
