#!/usr/bin/env python3
"""Offline behavior checks for the public AI routing rule generator."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import update_ai_rules as generator


REVISION = "a" * 40
NEXT_REVISION = "b" * 40
CLAUDE_CORE = (
    "DOMAIN-SUFFIX,anthropic.com",
    "DOMAIN-SUFFIX,clau.de",
    "DOMAIN-SUFFIX,claude.ai",
    "DOMAIN-SUFFIX,claude.com",
    "DOMAIN-SUFFIX,claude.dev",
    "DOMAIN-SUFFIX,claudemcpclient.com",
    "DOMAIN-SUFFIX,claudemcpcontent.com",
    "DOMAIN-SUFFIX,claudeusercontent.com",
    "DOMAIN,servd-anthropic-website.b-cdn.net",
    "DOMAIN,upstream-core.example.invalid",
)
CLAUDE_COMPATIBILITY_RULES = (
    "DOMAIN,anthropic.auth0.com",
    "DOMAIN,anthropic-com.ghost.io",
    "DOMAIN,anthropic.com.cdn.cloudflare.net",
    "DOMAIN-SUFFIX,sentry.io",
    "DOMAIN-SUFFIX,statsigapi.net",
)
AI_CORE = (
    "DOMAIN-SUFFIX,chatgpt.com",
    "DOMAIN-SUFFIX,openai.com",
    "DOMAIN,gemini.google.com",
    "DOMAIN-SUFFIX,openrouter.ai",
    "DOMAIN,copilot-proxy.githubusercontent.com",
)
AI_SYNTHETIC = tuple(
    f"DOMAIN-SUFFIX,provider-{number}.example.invalid" for number in range(7)
)
XAI_CORE = (
    "DOMAIN-SUFFIX,grok.com",
    "DOMAIN-SUFFIX,grokipedia.com",
    "DOMAIN-SUFFIX,x.ai",
    "DOMAIN-SUFFIX,grok.x.com",
)
CURSOR_CORE = (
    "DOMAIN-SUFFIX,cursor-cdn.com",
    "DOMAIN-SUFFIX,cursor.com",
    "DOMAIN-SUFFIX,cursor.sh",
    "DOMAIN-SUFFIX,cursorapi.com",
)
CURSOR_EXTRA = (
    "DOMAIN-SUFFIX,cursorvm.com",
    "DOMAIN,anysphere-binaries.s3.us-east-1.amazonaws.com",
)
# AI suffixes over the reviewed download hosts; the vendors' sites, APIs and sign-in stay in AI.
AI_DOWNLOAD_PARENTS = (
    "DOMAIN-SUFFIX,hf.co",
    "DOMAIN-SUFFIX,huggingface.co",
    "DOMAIN-SUFFIX,oaistatic.com",
    "DOMAIN-SUFFIX,codeium.com",
    "DOMAIN-SUFFIX,codeiumdata.com",
    "DOMAIN-SUFFIX,kiro.dev",
    "DOMAIN-SUFFIX,lmstudio.ai",
)
# The reviewed AI download hosts, written out independently of the generator constant.
DOWNLOAD_DOMAINS = (
    "us.aws.cdn.hf.co",
    "us.gcp.cdn.hf.co",
    "transfer.xethub.hf.co",
    "cas-bridge.xethub.hf.co",
    "cdn-lfs.hf.co",
    "cdn-lfs-us-1.hf.co",
    "cdn-lfs-eu-1.hf.co",
    "downloads.cursor.com",
    "anysphere-binaries.s3.us-east-1.amazonaws.com",
    "downloads.claude.ai",
    "persistent.oaistatic.com",
    "windsurf-stable.codeiumdata.com",
    "prod.download.desktop.kiro.dev",
    "download.crew.kiro.dev",
    "installers.lmstudio.ai",
)
DOWNLOAD_RULES = tuple(f"DOMAIN,{domain}" for domain in DOWNLOAD_DOMAINS)
# Same-vendor sign-in, API and web hosts (and near misses) that must keep matching an AI list first.
VENDOR_AI_DOMAINS = (
    "api.anthropic.com", "claude.ai", "child.downloads.claude.ai", "chatgpt.com", "cdn.oaistatic.com",
    "hf.co", "huggingface.co", "cas-server.xethub.hf.co", "other.cdn.hf.co", "cursor.com", "api2.cursor.sh",
    "server.codeium.com", "app.kiro.dev", "lmstudio.ai",
)
# Published lists from before the AI download hosts moved; written by hand, not by this generator.
PRE_MIGRATION_HIGH_TRAFFIC = (
    "DOMAIN-SUFFIX,youtube.com",
    "DOMAIN-SUFFIX,googlevideo.com",
    "DOMAIN-SUFFIX,twitch.tv",
    "DOMAIN-SUFFIX,tiktok.com",
    "DOMAIN,objects.githubusercontent.com",
    "DOMAIN,codeload.github.com",
    "DOMAIN,drive.usercontent.google.com",
)
PRE_MIGRATION_AI_META = (
    "DOMAIN-SUFFIX,anthropic.com",
    "DOMAIN-SUFFIX,claude.ai",
    "DOMAIN-SUFFIX,chatgpt.com",
    "DOMAIN-SUFFIX,openai.com",
    "DOMAIN-SUFFIX,oaistatic.com",
    "DOMAIN-SUFFIX,hf.co",
    "DOMAIN-SUFFIX,huggingface.co",
    "DOMAIN-SUFFIX,cursor.com",
    "DOMAIN-SUFFIX,cursorvm.com",
    "DOMAIN,anysphere-binaries.s3.us-east-1.amazonaws.com",
    "DOMAIN-SUFFIX,codeium.com",
    "DOMAIN-SUFFIX,codeiumdata.com",
    "DOMAIN-SUFFIX,kiro.dev",
    "DOMAIN-SUFFIX,lmstudio.ai",
)
AI_META_DOWNLOAD_HEADER = (
    "# Change: reviewed AI download hosts are published in HighTraffic.list when it carries them;"
    " otherwise they stay here.\n# https://github.com/lich13/loon-ai-rules#ai-download-hosts\n"
)
PRE_MIGRATION_FILES = {
    "HighTraffic.list": "# Public routing rules for Loon and mihomo. Generated; do not edit.\n"
                        "# Change: entries already in AI-Meta / AI-Kelee are left there.\n"
                        "# Rules: 7\n\n" + "\n".join(PRE_MIGRATION_HIGH_TRAFFIC) + "\n",
    "AI-Meta.list": "# Public routing rules for Loon and mihomo. Generated; do not edit.\n"
                    "# Additions: merge Cursor (hosted computers and exact download host).\n"
                    "# Rules: 14\n\n" + "\n".join(PRE_MIGRATION_AI_META) + "\n",
}
KELEE_XAI_FALLBACKS = (
    "DOMAIN,api.grokusercontent.com",
)
KELEE_CURSOR_FALLBACKS = (
    "DOMAIN,api.cursorvm.com",
)
REVIEWED_NETWORKS = tuple(
    rule for rule in generator.CLAUDE_EXTRA if rule.startswith(("IP-CIDR,", "IP-CIDR6,"))
)
YOUTUBE_CORE = (
    "DOMAIN-SUFFIX,youtube.com",
    "DOMAIN-SUFFIX,googlevideo.com",
    "DOMAIN-SUFFIX,ytimg.com",
    "DOMAIN-SUFFIX,youtubei.googleapis.com",
    "DOMAIN-SUFFIX,youtube-nocookie.com",
    "DOMAIN-SUFFIX,youtube",
    "DOMAIN,yt3.googleusercontent.com",
) + tuple(f"DOMAIN-SUFFIX,youtube.c{number}.example.invalid" for number in range(40))
TWITCH_CORE = ("DOMAIN-SUFFIX,twitch.tv", "DOMAIN-SUFFIX,ttvnw.net")
TIKTOK_CORE = ("DOMAIN-SUFFIX,tiktok.com", "DOMAIN-SUFFIX,tiktokcdn.com")
GITHUB_STORAGE = (
    "DOMAIN,github-cloud.s3.amazonaws.com",
    "DOMAIN,github-production-release-asset-2e65be.s3.amazonaws.com",
    "DOMAIN,productionresultssa0.blob.core.windows.net",
    "DOMAIN,productionresultssa19.blob.core.windows.net",
)
GITHUB_SITE = (
    "DOMAIN-SUFFIX,github.com",
    "DOMAIN-SUFFIX,githubusercontent.com",
    "DOMAIN-SUFFIX,ghcr.io",
    "DOMAIN,copilot-proxy.githubusercontent.com",
    "DOMAIN,github-api.arkoselabs.com",
) + tuple(f"DOMAIN-SUFFIX,github-site-{number}.example.invalid" for number in range(10))
GOOGLE_PLAY_REGEXES = tuple(f"DOMAIN-REGEX,{pattern}" for pattern in generator.COVERED_REGEXES)
GOOGLE_SITE = (
    "DOMAIN-SUFFIX,google.com",
    "DOMAIN-SUFFIX,googleapis.com",
    "DOMAIN-SUFFIX,googleusercontent.com",
    "DOMAIN-SUFFIX,googleplay.com",
    "DOMAIN-SUFFIX,play.google.com",
    "DOMAIN-SUFFIX,xn--ngstr-lra8j.com",
    "DOMAIN-SUFFIX,google",
    "DOMAIN,gemini.google.com",
    "DOMAIN-SUFFIX,youtube.com",
    "DOMAIN-SUFFIX,googlevideo.com",
) + tuple(f"DOMAIN-SUFFIX,google-site-{number}.example.invalid" for number in range(100))
KELEE_ADDITIONS = (
    "DOMAIN-SUFFIX,supplement.example.invalid",
    "DOMAIN,standalone.example.invalid",
)


def source_text(lines):
    return "\n".join(lines) + "\n"


def valid_sources():
    """Independent public service expectations plus synthetic deduplication cases."""
    claude = source_text(CLAUDE_CORE)
    ai = source_text(AI_CORE + AI_SYNTHETIC + AI_DOWNLOAD_PARENTS + XAI_CORE + CURSOR_CORE + CLAUDE_CORE + (
        "DOMAIN,api.anthropic.com",
        "DOMAIN,download.claude.app",
        "DOMAIN,api.provider-0.example.invalid",
        "DOMAIN-SUFFIX,child.provider-0.example.invalid",
    ) + REVIEWED_NETWORKS)
    kelee = ai + source_text(KELEE_ADDITIONS + KELEE_XAI_FALLBACKS + KELEE_CURSOR_FALLBACKS + (
        "DOMAIN,api.supplement.example.invalid",
        "DOMAIN-SUFFIX,child.supplement.example.invalid",
        "DOMAIN,standalone.example.invalid",
        "DOMAIN,api.github.com",
    ))
    return {
        "meta_ai": ai,
        "meta_claude": claude,
        "meta_cursor": source_text(CURSOR_CORE),
        "meta_youtube": source_text(YOUTUBE_CORE),
        "meta_twitch": source_text(TWITCH_CORE),
        "meta_tiktok": source_text(TIKTOK_CORE),
        "meta_github": source_text(GITHUB_SITE + GITHUB_STORAGE),
        "meta_google": source_text(GOOGLE_SITE + GOOGLE_PLAY_REGEXES),
        "kelee": kelee,
    }


class FixtureFetch:
    def __init__(self, sources=None, revision=REVISION):
        self.sources = valid_sources() if sources is None else sources
        base = f"{generator.META_RAW}/{revision}/geo/geosite/classical"
        self.responses = {
            generator.META_HEAD: json.dumps({"sha": revision}),
            f"{base}/category-ai-!cn.list": self.sources["meta_ai"],
            f"{base}/anthropic.list": self.sources["meta_claude"],
            f"{base}/cursor.list": self.sources["meta_cursor"],
            f"{base}/youtube.list": self.sources["meta_youtube"],
            f"{base}/twitch.list": self.sources["meta_twitch"],
            f"{base}/tiktok.list": self.sources["meta_tiktok"],
            f"{base}/github.list": self.sources["meta_github"],
            f"{base}/google.list": self.sources["meta_google"],
            generator.KELEE_URL: self.sources["kelee"],
        }
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        if url not in self.responses:
            raise AssertionError("request is outside the fixed source fixture")
        response = self.responses[url]
        if isinstance(response, Exception):
            raise response
        return response


def first_hit(rules, domain):
    """The list a client matches first (LIST_ORDER), or None."""
    return next((name for name in generator.LIST_ORDER if generator.domain_matches(rules[name], domain)), None)


def snapshot(directory):
    result = {}
    for name in generator.OUTPUT_NAMES:
        path = directory / name
        stat = path.stat()
        result[name] = (path.read_bytes(), stat.st_mtime_ns, stat.st_ino)
    return result


class OfflineTestCase(unittest.TestCase):
    def setUp(self):
        network = patch.object(
            generator.subprocess, "run",
            side_effect=AssertionError("network requests are forbidden in these tests"),
        )
        network.start()
        self.addCleanup(network.stop)


class ParseRuleTests(OfflineTestCase):
    def test_domain_rules_normalize_case_and_whitespace(self):
        for kind in ("DOMAIN", "DOMAIN-SUFFIX"):
            with self.subTest(kind=kind):
                self.assertEqual(
                    generator.parse_rule(f"  {kind} , API.Example.Invalid  "),
                    f"{kind},api.example.invalid",
                )

    def test_audited_conjunctions_accept_both_operand_orders(self):
        self.assertEqual(len(generator.ALLOWED_CONJUNCTIONS), 4)
        for keyword, suffix in generator.ALLOWED_CONJUNCTIONS:
            expected = f"AND,((DOMAIN-KEYWORD,{keyword}),(DOMAIN-SUFFIX,{suffix}))"
            reverse = f" AND, ((DOMAIN-SUFFIX, {suffix}), (DOMAIN-KEYWORD, {keyword})) "
            with self.subTest(keyword=keyword):
                self.assertEqual(generator.parse_rule(expected), expected)
                self.assertEqual(generator.parse_rule(reverse), expected)

    def test_azure_regex_converts_to_the_audited_conjunction(self):
        self.assertEqual(
            generator.parse_rule(f"DOMAIN-REGEX,{generator.AZURE_REGEX}"),
            "AND,((DOMAIN-KEYWORD,chatgpt-async-webps-prod-),(DOMAIN-SUFFIX,webpubsub.azure.com))",
        )

    def test_only_both_reviewed_ip_networks_are_accepted(self):
        self.assertEqual(len(REVIEWED_NETWORKS), 2)
        self.assertEqual({line.split(",")[0] for line in REVIEWED_NETWORKS}, {"IP-CIDR", "IP-CIDR6"})
        for line in REVIEWED_NETWORKS:
            with self.subTest(family=line.split(",")[0]):
                self.assertEqual(generator.parse_rule(line), line)

    def test_unknown_syntax_regex_and_ip_rules_are_rejected(self):
        invalid = (
            "DOMAIN,example.invalid,DIRECT",
            "DOMAIN-KEYWORD,example",
            r"DOMAIN-REGEX,^.*\.example\.invalid$",
            "DOMAIN-REGEX," + generator.AZURE_REGEX.replace(r"\S+", ".*"),
            "AND,((DOMAIN-KEYWORD,example),(DOMAIN-SUFFIX,example.invalid))",
            "OR,((DOMAIN,one.example.invalid),(DOMAIN,two.example.invalid))",
            "IP-CIDR,127.0.0.1/32,no-resolve",
            "IP-CIDR6,::1/128,no-resolve",
            "IP-CIDR,127.0.0.1/8,no-resolve",
            "IP-CIDR,127.0.0.256/32,no-resolve",
            "IP-ASN,64512,no-resolve",
            "PROCESS-NAME,fixture-process",
            "MATCH,DIRECT",
        )
        for line in invalid:
            with self.subTest(rule=line.split(",")[0]):
                with self.assertRaises(generator.RuleError):
                    generator.parse_rule(line)

    def test_reviewed_ips_still_require_the_correct_family_and_no_resolve(self):
        for line in REVIEWED_NETWORKS:
            kind, network, _ = line.split(",")
            other_family = "IP-CIDR6" if kind == "IP-CIDR" else "IP-CIDR"
            for invalid in (f"{kind},{network}", f"{other_family},{network},no-resolve", line + ",DIRECT"):
                with self.subTest(family=kind):
                    with self.assertRaises(generator.RuleError):
                        generator.parse_rule(invalid)

    def test_malformed_domains_are_rejected(self):
        for domain in ("", "example", "*.example.invalid", "-bad.example.invalid", "bad-.example.invalid", "example.invalid."):
            with self.subTest(domain=domain):
                with self.assertRaises(generator.RuleError):
                    generator.parse_rule(f"DOMAIN,{domain}")

    def test_bom_comments_blank_lines_and_duplicates_are_handled(self):
        self.assertEqual(
            generator.parse_rules("\ufeff# fixture\r\n\r\nDOMAIN,API.Example.Invalid\r\n  # comment\r\nDOMAIN,api.example.invalid\n", "fixture"),
            {"DOMAIN,api.example.invalid"},
        )

    def test_unknown_rule_reports_the_source_and_line_number(self):
        with self.assertRaisesRegex(generator.RuleError, r"fixture:3: unsupported rule type"):
            generator.parse_rules("# fixture\nDOMAIN,example.invalid\nIP-ASN,64512\n", "fixture")

    def test_empty_and_oversized_sources_are_rejected(self):
        for text in ("", "\ufeff# only a comment\n\n", "#" + "x" * 2_000_000):
            with self.subTest(length=len(text)):
                with self.assertRaises(generator.RuleError):
                    generator.parse_rules(text, "fixture")


class BuildRulesTests(OfflineTestCase):
    def test_complete_claude_core_and_approved_supplements_are_merged_into_ai_meta(self):
        built = generator.build_rules(**valid_sources())
        ai_meta = built["AI-Meta.list"]
        for rule in CLAUDE_CORE + ("DOMAIN-SUFFIX,claude.app",) + REVIEWED_NETWORKS + CLAUDE_COMPATIBILITY_RULES:
            with self.subTest(rule=rule):
                self.assertIn(rule, ai_meta)
        self.assertNotIn("Claude.list", built)

    def test_cursor_core_and_approved_additions_are_merged_into_ai_meta(self):
        sources = valid_sources()
        # Source integrity is still checked by the AI-Meta builder, download host included.
        merged = generator.build_ai_meta(sources["meta_ai"], sources["meta_claude"], sources["meta_cursor"], [])
        for rule in CURSOR_CORE + CURSOR_EXTRA:
            with self.subTest(merged=rule):
                self.assertIn(rule, merged)
        built = generator.build_rules(**sources)
        for rule in CURSOR_CORE + CURSOR_EXTRA[:1]:
            with self.subTest(rule=rule):
                self.assertIn(rule, built["AI-Meta.list"])
        # The reviewed download host is published only in HighTraffic.
        self.assertIn(CURSOR_EXTRA[1], built["HighTraffic.list"])
        self.assertNotIn(CURSOR_EXTRA[1], built["AI-Meta.list"])
        self.assertNotIn("Cursor.list", built)
        self.assertEqual(set(built), set(generator.OUTPUT_NAMES))

    def test_cursor_suffixes_match_multiple_subdomain_levels(self):
        ai_meta = generator.build_rules(**valid_sources())["AI-Meta.list"]
        for suffix in tuple(rule.split(",", 1)[1] for rule in CURSOR_CORE) + ("cursorvm.com",):
            for domain in (suffix, "fixture." + suffix, "nested.fixture." + suffix):
                with self.subTest(domain=domain):
                    self.assertTrue(generator.domain_matches(ai_meta, domain))
            for domain in ("not" + suffix, suffix + ".example.invalid", suffix.replace(".", "-")):
                with self.subTest(domain=domain):
                    self.assertFalse(generator.domain_matches(ai_meta, domain))

    def test_cursor_exact_download_host_does_not_expand_to_other_tenants(self):
        built = generator.build_rules(**valid_sources())
        high = built["HighTraffic.list"]
        host = "anysphere-binaries.s3.us-east-1.amazonaws.com"
        other_tenants = (
            "amazonaws.com", "s3.us-east-1.amazonaws.com", "other.s3.us-east-1.amazonaws.com",
            "other-binaries.s3.us-east-1.amazonaws.com",
            "anysphere-binaries.s3.us-east-2.amazonaws.com",
            "child.anysphere-binaries.s3.us-east-1.amazonaws.com",
        )
        self.assertIn("DOMAIN," + host, high)
        self.assertNotIn("DOMAIN-SUFFIX," + host, high)
        self.assertTrue(generator.domain_matches(high, host))
        for domain in other_tenants:
            for name, rules in built.items():
                with self.subTest(domain=domain, output=name):
                    self.assertFalse(generator.domain_matches(rules, domain))

    def test_cursor_fallbacks_are_deduped_from_kelee_and_xai_stays_in_ai_outputs(self):
        built = generator.build_rules(**valid_sources())
        self.assertTrue(generator.domain_matches(built["AI-Meta.list"], "api.cursorvm.com"))
        for rule in KELEE_CURSOR_FALLBACKS:
            self.assertNotIn(rule, built["AI-Kelee.list"])
        self.assertFalse(any("cursor" in rule for rule in built["AI-Kelee.list"]))
        self.assertTrue(generator.domain_matches(built["AI-Kelee.list"], "api.github.com"))
        for rule in XAI_CORE + CURSOR_CORE + CURSOR_EXTRA[:1]:
            self.assertIn(rule, built["AI-Meta.list"])
        for rule in KELEE_XAI_FALLBACKS:
            self.assertIn(rule, built["AI-Kelee.list"])

    def test_cursor_skips_shared_infrastructure_github_and_other_provider_domains(self):
        baseline = generator.build_rules(**valid_sources())
        blocked = tuple(generator.SHARED_INFRASTRUCTURE) + tuple(generator.CLAUDE_SUFFIXES) + (
            "github.com", "x.com", "twitter.com", "claude.app", "spacex.ai", "amazonaws.com",
            "s3.us-east-1.amazonaws.com", "chatgpt.com", "openai.com", "google.com",
            "grok.com", "x.ai", "grokipedia.com", "grokusercontent.com",
        )
        for domain in blocked:
            with self.subTest(domain=domain):
                sources = valid_sources()
                sources["meta_cursor"] += f"DOMAIN-SUFFIX,{domain}\n"
                warnings = []
                self.assertEqual(generator.build_rules(**sources, warnings=warnings), baseline)
                self.assertIn(f"Meta Cursor: skipped DOMAIN-SUFFIX,{domain} "
                              "(unrelated service or shared infrastructure)", warnings)

    def test_cursor_sources_require_each_core_domain_as_a_suffix_rule(self):
        for source, core in (("meta_cursor", CURSOR_CORE),):
            for line in core:
                with self.subTest(source=source, rule=line):
                    sources = valid_sources()
                    sources[source] = source_text(item for item in core if item != line) + line.replace(
                        "DOMAIN-SUFFIX,", "DOMAIN,"
                    ) + "\n"
                    with self.assertRaisesRegex(generator.RuleError, "source lost required domains"):
                        generator.build_rules(**sources)

    def test_cursor_core_domains_are_individually_required(self):
        for source, core in (("meta_cursor", CURSOR_CORE),):
            for line in core:
                with self.subTest(source=source, rule=line):
                    sources = valid_sources()
                    sources[source] = source_text(item for item in core if item != line)
                    with self.assertRaisesRegex(generator.RuleError, "source lost required domains"):
                        generator.build_rules(**sources)

    def test_shared_compatibility_suffixes_cover_subdomains_with_label_boundaries(self):
        ai_meta = generator.build_rules(**valid_sources())["AI-Meta.list"]
        for suffix in ("sentry.io", "statsigapi.net"):
            for domain in (suffix, "fixture." + suffix, "nested.fixture." + suffix):
                with self.subTest(domain=domain):
                    self.assertTrue(generator.domain_matches(ai_meta, domain))
            for domain in ("not" + suffix, suffix + ".example.invalid", suffix.replace(".", "-")):
                with self.subTest(domain=domain):
                    self.assertFalse(generator.domain_matches(ai_meta, domain))
        for domain in ("sentry.i0", "statsigapi.ne", "statsigapi.com"):
            with self.subTest(domain=domain):
                self.assertFalse(generator.domain_matches(ai_meta, domain))

    def test_anthropic_external_hosts_are_exact_without_other_tenant_coverage(self):
        ai_meta = generator.build_rules(**valid_sources())["AI-Meta.list"]
        external_hosts = (
            ("anthropic.auth0.com", "auth0.com", "fixture.auth0.com"),
            ("anthropic-com.ghost.io", "ghost.io", "fixture.ghost.io"),
            ("anthropic.com.cdn.cloudflare.net", "cloudflare.net", "fixture.cdn.cloudflare.net"),
        )
        for host, platform, other_tenant in external_hosts:
            with self.subTest(host=host):
                self.assertIn("DOMAIN," + host, ai_meta)
                self.assertNotIn("DOMAIN-SUFFIX," + host, ai_meta)
                self.assertTrue(generator.domain_matches(ai_meta, host))
            for domain in (platform, other_tenant, "child." + host, "not" + host,
                           host + ".example.invalid"):
                with self.subTest(domain=domain):
                    self.assertFalse(generator.domain_matches(ai_meta, domain))

    def test_claude_is_merged_into_ai_meta_and_deduped_from_kelee(self):
        built = generator.build_rules(**valid_sources())
        expected_claude = set(CLAUDE_CORE + ("DOMAIN-SUFFIX,claude.app",)
                              + REVIEWED_NETWORKS + CLAUDE_COMPATIBILITY_RULES)
        self.assertEqual(
            built["AI-Meta.list"],
            sorted(set(AI_CORE + AI_SYNTHETIC + AI_DOWNLOAD_PARENTS + XAI_CORE + CURSOR_CORE + CURSOR_EXTRA[:1])
                   | expected_claude),
        )
        self.assertEqual(built["AI-Kelee.list"], sorted(KELEE_ADDITIONS + KELEE_XAI_FALLBACKS + ("DOMAIN,api.github.com",)))
        self.assertTrue(expected_claude.issubset(built["AI-Meta.list"]))
        self.assertTrue(expected_claude.isdisjoint(built["AI-Kelee.list"]))
        self.assertNotIn("Claude.list", built)
        self.assertNotIn("Cursor.list", built)

    def test_compatibility_rules_and_subdomains_are_deduped_into_ai_meta(self):
        baseline = generator.build_rules(**valid_sources())
        covered = CLAUDE_COMPATIBILITY_RULES + (
            "DOMAIN,fixture.sentry.io",
            "DOMAIN,nested.fixture.sentry.io",
            "DOMAIN-SUFFIX,fixture.sentry.io",
            "DOMAIN,fixture.statsigapi.net",
            "DOMAIN,nested.fixture.statsigapi.net",
            "DOMAIN-SUFFIX,fixture.statsigapi.net",
        )
        for source in ("meta_ai", "kelee"):
            with self.subTest(source=source):
                sources = valid_sources()
                sources[source] += source_text(covered)
                self.assertEqual(generator.build_rules(**sources), baseline)

    def test_compatibility_duplicates_in_all_sources_do_not_change_output(self):
        sources = valid_sources()
        repeated = dict(sources)
        for name in ("meta_ai", "meta_claude", "kelee"):
            repeated[name] += source_text(CLAUDE_COMPATIBILITY_RULES * 3)
        self.assertEqual(generator.build_rules(**repeated), generator.build_rules(**sources))

    def test_compatibility_deduplication_keeps_other_tenants_and_near_miss_hosts(self):
        baseline = generator.build_rules(**valid_sources())
        retained = (
            "DOMAIN,fixture.auth0.com",
            "DOMAIN,fixture.ghost.io",
            "DOMAIN,fixture.cdn.cloudflare.net",
            "DOMAIN,child.anthropic.auth0.com",
            "DOMAIN,child.anthropic-com.ghost.io",
            "DOMAIN,child.anthropic.com.cdn.cloudflare.net",
            "DOMAIN,notsentry.io",
            "DOMAIN,sentry.io.example.invalid",
            "DOMAIN,notstatsigapi.net",
            "DOMAIN,statsigapi.net.example.invalid",
        )
        for source, output in (("meta_ai", "AI-Meta.list"), ("kelee", "AI-Kelee.list")):
            with self.subTest(source=source):
                sources = valid_sources()
                sources[source] += source_text(retained)
                expected = dict(baseline)
                expected[output] = sorted(baseline[output] + list(retained))
                self.assertEqual(generator.build_rules(**sources), expected)

    def test_kelee_deduplication_respects_suffix_boundaries_and_exact_rules(self):
        sources = valid_sources()
        sources["meta_ai"] += "DOMAIN,exact.example.invalid\n"
        additions = (
            "DOMAIN-SUFFIX,exact.example.invalid",
            "DOMAIN,otherprovider-0.example.invalid",
            "DOMAIN,api.provider-0.example.invalid",
        )
        sources["kelee"] += source_text(additions)
        built = generator.build_rules(**sources)
        self.assertEqual(
            built["AI-Kelee.list"],
            sorted(KELEE_ADDITIONS + KELEE_XAI_FALLBACKS + ("DOMAIN,api.github.com",) + additions[:2]),
        )

    def test_unapproved_shared_platforms_and_telemetry_do_not_enter_claude(self):
        baseline = generator.build_rules(**valid_sources())
        blocked = (
            "datadoghq.com", "datadoghq.eu", "sift.com", "siftscience.com",
            "intercom.io", "intercomcdn.com", "cloudflare.com", "cloudflare.net",
            "b-cdn.net", "auth0.com", "ghost.io", "usefathom.com", "github.com",
            "githubusercontent.com", "googleapis.com", "browser-intake-us5-datadoghq.com",
        )
        for domain in blocked:
            for kind in ("DOMAIN", "DOMAIN-SUFFIX"):
                with self.subTest(domain=domain, kind=kind):
                    sources = valid_sources()
                    sources["meta_claude"] += f"{kind},{domain}\n"
                    warnings = []
                    self.assertEqual(generator.build_rules(**sources, warnings=warnings), baseline)
                    self.assertTrue(any(f"{kind},{domain} (shared infrastructure" in item for item in warnings))

    def test_unknown_rule_is_skipped_with_a_warning_in_every_source(self):
        baseline = generator.build_rules(**valid_sources())
        for source in valid_sources():
            for line in ("IP-ASN,64512,no-resolve", "URL-REGEX,^https://fixture", "DOMAIN-SUFFIX,com"):
                with self.subTest(source=source, rule=line):
                    sources = valid_sources()
                    sources[source] += line + "\n"
                    warnings = []
                    self.assertEqual(generator.build_rules(**sources, warnings=warnings), baseline)
                    self.assertTrue(any("skipped" in item and line in item for item in warnings), warnings)

    def test_a_source_that_is_mostly_unsupported_lines_is_treated_as_broken(self):
        sources = valid_sources()
        sources["meta_twitch"] += "<html>\n" * 10
        with self.assertRaisesRegex(generator.RuleError, "Meta Twitch: 10 of 12 lines are not supported"):
            generator.build_rules(**sources)
        with self.assertRaisesRegex(generator.RuleError, "Meta Twitch:2: unsupported"):
            generator.parse_rules("DOMAIN,twitch.tv\n<html>\n", "Meta Twitch")

    def test_anthropic_upstream_cannot_expand_to_ip_rules(self):
        sources = valid_sources()
        sources["meta_claude"] += source_text(REVIEWED_NETWORKS)
        warnings = []
        built = generator.build_rules(**sources, warnings=warnings)
        self.assertEqual(built, generator.build_rules(**valid_sources()))
        self.assertIn(f"Meta Anthropic: skipped non-domain rule {REVIEWED_NETWORKS[0]}", warnings)

    def test_ordinary_github_is_skipped_but_copilot_is_retained(self):
        baseline = generator.build_rules(**valid_sources())
        self.assertIn("DOMAIN,copilot-proxy.githubusercontent.com", baseline["AI-Meta.list"])
        for source in ("meta_ai", "kelee"):
            with self.subTest(source=source):
                sources = valid_sources()
                sources[source] += "DOMAIN-SUFFIX,github.com\n"
                warnings = []
                self.assertEqual(generator.build_rules(**sources, warnings=warnings), baseline)
                self.assertTrue(any("DOMAIN-SUFFIX,github.com (entire GitHub site)" in item for item in warnings))

    def test_each_required_claude_domain_and_website_cdn_is_guarded(self):
        for line in CLAUDE_CORE[:-1]:
            with self.subTest(rule=line):
                sources = valid_sources()
                sources["meta_claude"] = source_text(item for item in CLAUDE_CORE if item != line)
                with self.assertRaisesRegex(generator.RuleError, "Anthropic source lost"):
                    generator.build_rules(**sources)

    def test_each_required_ai_service_is_guarded(self):
        for line in AI_CORE:
            with self.subTest(rule=line):
                sources = valid_sources()
                sources["meta_ai"] = source_text(item for item in sources["meta_ai"].splitlines() if item != line)
                with self.assertRaisesRegex(generator.RuleError, "Meta AI source lost required services"):
                    generator.build_rules(**sources)

    def test_empty_sources_and_missing_supplements_are_rejected(self):
        for source in valid_sources():
            with self.subTest(source=source):
                sources = valid_sources()
                sources[source] = "# empty fixture\n"
                with self.assertRaises(generator.RuleError):
                    generator.build_rules(**sources)
        sources = valid_sources()
        sources["kelee"] = sources["meta_ai"]
        with self.assertRaisesRegex(generator.RuleError, "incomplete AI sources"):
            generator.build_rules(**sources)

    def test_suspiciously_small_ai_source_is_rejected(self):
        sources = valid_sources()
        sources["meta_ai"] = source_text(AI_CORE)
        with self.assertRaisesRegex(generator.RuleError, "incomplete AI sources"):
            generator.build_rules(**sources)

    def test_input_order_comments_and_duplicates_do_not_change_output(self):
        sources = valid_sources()
        rearranged = {
            name: "# regenerated upstream fixture\n" + source_text(reversed(text.splitlines())) + text
            for name, text in sources.items()
        }
        self.assertEqual(generator.build_rules(**sources), generator.build_rules(**rearranged))


class TrafficListTests(OfflineTestCase):
    def test_single_label_suffixes_are_limited_to_reviewed_google_tlds(self):
        self.assertEqual(generator.parse_rule("DOMAIN-SUFFIX,YouTube"), "DOMAIN-SUFFIX,youtube")
        for line in ("DOMAIN-SUFFIX,com", "DOMAIN-SUFFIX,net", "DOMAIN,google", "DOMAIN,youtube"):
            with self.subTest(rule=line):
                with self.assertRaises(generator.RuleError):
                    generator.parse_rule(line)

    def test_youtube_is_only_in_high_traffic(self):
        built = generator.build_rules(**valid_sources())
        for domain in ("www.youtube.com", "rr1---sn-abc.googlevideo.com", "i.ytimg.com",
                       "youtubei.googleapis.com", "yt3.googleusercontent.com", "www.youtube-nocookie.com"):
            with self.subTest(domain=domain):
                self.assertTrue(generator.domain_matches(built["HighTraffic.list"], domain))
        for domain in ("www.youtube.com", "rr1---sn-abc.googlevideo.com", "fixture.youtube"):
            with self.subTest(google=domain):
                self.assertFalse(generator.domain_matches(built["Google.list"], domain))
        self.assertFalse(any("youtube" in rule or "googlevideo" in rule for rule in built["Google.list"]))

    def test_high_traffic_has_twitch_tiktok_drive_photos_and_github_downloads(self):
        high = generator.build_rules(**valid_sources())["HighTraffic.list"]
        for domain in ("twitch.tv", "video.ttvnw.net", "www.tiktok.com", "drive.usercontent.google.com",
                       "doc-0s-2c-docs.googleusercontent.com", "lh3.googleusercontent.com",
                       "photos.fife.usercontent.google.com", "video-downloads.googleusercontent.com",
                       "objects.githubusercontent.com", "release-assets.githubusercontent.com",
                       "raw.githubusercontent.com", "codeload.github.com", "ghcr.io",
                       "pkg-containers.githubusercontent.com", "github-cloud.s3.amazonaws.com",
                       "github-production-release-asset-2e65be.s3.amazonaws.com",
                       "productionresultssa19.blob.core.windows.net"):
            with self.subTest(domain=domain):
                self.assertTrue(generator.domain_matches(high, domain))

    def test_high_traffic_never_takes_whole_shared_or_account_domains(self):
        high = generator.build_rules(**valid_sources())["HighTraffic.list"]
        for domain in ("google.com", "accounts.google.com", "drive.google.com", "photos.google.com",
                       "www.googleapis.com", "googleusercontent.com", "lh7-fixture.googleusercontent.com",
                       "github.com", "api.github.com", "avatars.githubusercontent.com",
                       "other.s3.amazonaws.com", "productionresultssa0.blob.core.windows.net.example.invalid"):
            with self.subTest(domain=domain):
                self.assertFalse(generator.domain_matches(high, domain))

    def test_upstream_whole_shared_suffix_in_high_traffic_is_skipped(self):
        baseline = generator.build_rules(**valid_sources())
        for source in ("meta_youtube", "meta_twitch", "meta_tiktok"):
            for domain in ("googleapis.com", "googleusercontent.com", "github.com", "cloudfront.net"):
                with self.subTest(source=source, domain=domain):
                    sources = valid_sources()
                    sources[source] += f"DOMAIN-SUFFIX,{domain}\n"
                    warnings = []
                    built = generator.build_rules(**sources, warnings=warnings)
                    self.assertEqual(built["HighTraffic.list"], baseline["HighTraffic.list"])
                    self.assertTrue(any(f"DOMAIN-SUFFIX,{domain} (entire shared domain)" in item for item in warnings))

    def test_github_list_drops_downloads_and_copilot(self):
        built = generator.build_rules(**valid_sources())
        github = built["GitHub.list"]
        self.assertIn("DOMAIN-SUFFIX,github.com", github)
        self.assertIn("DOMAIN-SUFFIX,githubusercontent.com", github)
        self.assertIn("DOMAIN,github-api.arkoselabs.com", github)
        for rule in GITHUB_STORAGE + ("DOMAIN-SUFFIX,ghcr.io", "DOMAIN,copilot-proxy.githubusercontent.com"):
            with self.subTest(rule=rule):
                self.assertNotIn(rule, github)
        self.assertIn("DOMAIN,copilot-proxy.githubusercontent.com", built["AI-Meta.list"])

    def test_github_source_without_storage_hosts_is_rejected(self):
        sources = valid_sources()
        sources["meta_github"] = source_text(GITHUB_SITE)
        with self.assertRaisesRegex(generator.RuleError, "download storage hosts"):
            generator.build_rules(**sources)

    def test_google_list_keeps_play_and_drops_ai_and_covered_regexes(self):
        built = generator.build_rules(**valid_sources())
        google = built["Google.list"]
        for domain in ("play.google.com", "googleplay.com", "accounts.google.com", "colab.research.google.com",
                       "www.googleapis.com", "fixture.google"):
            with self.subTest(domain=domain):
                self.assertTrue(generator.domain_matches(google, domain))
        self.assertNotIn("DOMAIN,gemini.google.com", google)
        self.assertIn("DOMAIN,gemini.google.com", built["AI-Meta.list"])
        self.assertFalse(any(rule.startswith("DOMAIN-REGEX") for rules in built.values() for rule in rules))

    def test_unreviewed_google_regex_is_skipped(self):
        sources = valid_sources()
        sources["meta_google"] += "DOMAIN-REGEX,^fixture\\.example\\.invalid$\n"
        warnings = []
        self.assertEqual(generator.build_rules(**sources, warnings=warnings), generator.build_rules(**valid_sources()))
        self.assertTrue(any("skipped unreviewed regex rule" in item for item in warnings))
        with self.assertRaisesRegex(generator.RuleError, "unreviewed regex"):
            generator.strip_covered_regexes(sources["meta_google"], "Meta Google")

    def test_published_lists_never_share_a_rule(self):
        built = generator.build_rules(**valid_sources())
        names = list(built)
        for index, first in enumerate(names):
            for second in names[index + 1:]:
                with self.subTest(first=first, second=second):
                    self.assertFalse(set(built[first]) & set(built[second]))

    def test_ai_entries_win_over_high_traffic_and_are_reported(self):
        sources = valid_sources()
        sources["meta_ai"] += "DOMAIN-SUFFIX,yt3.googleusercontent.com\n"
        warnings = []
        built = generator.build_rules(**sources, warnings=warnings)
        self.assertIn("DOMAIN-SUFFIX,yt3.googleusercontent.com", built["AI-Meta.list"])
        self.assertNotIn("DOMAIN,yt3.googleusercontent.com", built["HighTraffic.list"])
        self.assertIn("HighTraffic: DOMAIN,yt3.googleusercontent.com is already an AI rule; "
                      "kept only in the AI lists", warnings)

    def test_ai_conflict_under_a_high_traffic_suffix_is_resolved_and_ai_wins(self):
        for source, output in (("meta_ai", "AI-Meta.list"), ("kelee", "AI-Kelee.list")):
            with self.subTest(source=source):
                sources = valid_sources()
                sources[source] += "DOMAIN,ai-fixture.youtube.com\n"
                warnings = []
                built = generator.build_rules(**sources, warnings=warnings)
                self.assertIn("DOMAIN,ai-fixture.youtube.com", built[output])
                self.assertNotIn("DOMAIN-SUFFIX,youtube.com", built["HighTraffic.list"])
                self.assertFalse(generator.domain_matches(built["HighTraffic.list"], "ai-fixture.youtube.com"))
                self.assertIn("HighTraffic: dropped DOMAIN-SUFFIX,youtube.com; it would capture AI rule "
                              "DOMAIN,ai-fixture.youtube.com", warnings)
                # The rest of HighTraffic is still published; other YouTube traffic falls through to Google.
                self.assertTrue(generator.domain_matches(built["HighTraffic.list"], "rr1.googlevideo.com"))
                self.assertTrue(any("YouTube is routed by Google.list" in item for item in warnings))
                generator.verify_invariants(built)

    def test_required_traffic_domains_are_guarded(self):
        cases = (
            ("meta_youtube", "DOMAIN-SUFFIX,googlevideo.com"),
            ("meta_twitch", "DOMAIN-SUFFIX,twitch.tv"),
            ("meta_tiktok", "DOMAIN-SUFFIX,tiktok.com"),
            ("meta_github", "DOMAIN-SUFFIX,github.com"),
            ("meta_google", "DOMAIN-SUFFIX,googleapis.com"),
        )
        for source, line in cases:
            with self.subTest(source=source):
                sources = valid_sources()
                sources[source] = source_text(item for item in sources[source].splitlines() if item != line)
                with self.assertRaisesRegex(generator.RuleError, "source lost required domains"):
                    generator.build_rules(**sources)


class AiDownloadHostTests(OfflineTestCase):
    def assert_download_hosts_hit(self, rules, expected):
        for domain in DOWNLOAD_DOMAINS:
            with self.subTest(download=domain):
                self.assertEqual(first_hit(rules, domain), expected)
        for domain in VENDOR_AI_DOMAINS:
            with self.subTest(vendor=domain):
                self.assertIn(first_hit(rules, domain), ("AI-Meta.list", "AI-Kelee.list"))

    def test_reviewed_download_hosts_are_exact_vendor_hosts_covered_by_ai(self):
        self.assertEqual(len(DOWNLOAD_DOMAINS), 15)
        self.assertEqual(len(set(DOWNLOAD_DOMAINS)), len(DOWNLOAD_DOMAINS))
        self.assertEqual(len(set(generator.AI_DOWNLOAD_HOSTS)), len(generator.AI_DOWNLOAD_HOSTS))
        self.assertEqual(set(generator.AI_DOWNLOAD_HOSTS), set(DOWNLOAD_RULES))
        for host in ("cas-server.xethub.hf.co", "hf.co", "huggingface.co", "cdn.oaistatic.com", "claude.ai"):
            self.assertNotIn(host, DOWNLOAD_DOMAINS)
        sources = valid_sources()
        before_split = generator.build_ai_meta(sources["meta_ai"], sources["meta_claude"], sources["meta_cursor"], [])
        for rule in DOWNLOAD_RULES:
            with self.subTest(rule=rule):
                self.assertTrue(rule.startswith("DOMAIN,"))
                self.assertEqual(generator.parse_rule(rule), rule)
                self.assertEqual(generator.drop_matching({rule}, generator.HIGH_TRAFFIC_FORBIDDEN, "fixture",
                                                         "entire shared domain", []), {rule})
                self.assertTrue(generator.domain_matches(before_split, rule.split(",", 1)[1]))

    def test_unreviewable_download_host_constant_fails_only_high_traffic(self):
        for invalid in ("DOMAIN-SUFFIX,cdn.hf.co", "DOMAIN,s3.amazonaws.com", "DOMAIN,Downloads.Claude.ai"):
            with self.subTest(rule=invalid):
                with patch.object(generator, "AI_DOWNLOAD_HOSTS", generator.AI_DOWNLOAD_HOSTS + (invalid,)):
                    rules, status, failures = generator.build_lists(valid_sources())
                self.assertEqual(set(failures), {"HighTraffic.list"})
                self.assertIn("AI download hosts", failures["HighTraffic.list"])
                self.assertEqual(status["HighTraffic.list"], "missing")
                self.assertEqual(first_hit(rules, "downloads.claude.ai"), "AI-Meta.list")

    def test_download_hosts_first_hit_high_traffic_and_vendor_services_stay_in_ai(self):
        warnings = []
        built = generator.build_rules(**valid_sources(), warnings=warnings)
        self.assert_download_hosts_hit(built, "HighTraffic.list")
        for rule in DOWNLOAD_RULES:
            with self.subTest(rule=rule):
                self.assertIn(rule, built["HighTraffic.list"])
                self.assertNotIn(rule, built["AI-Meta.list"] + built["AI-Kelee.list"])
                self.assertFalse(any(rule in item for item in warnings), warnings)

    def test_exact_ai_entries_move_and_an_ai_suffix_on_the_host_keeps_priority(self):
        sources = valid_sources()
        for name in ("meta_ai", "kelee"):
            sources[name] = sources[name].replace("DOMAIN-SUFFIX,lmstudio.ai\n", "")
        sources["kelee"] += "DOMAIN,installers.lmstudio.ai\n"
        built = generator.build_rules(**sources)
        self.assertEqual(first_hit(built, "installers.lmstudio.ai"), "HighTraffic.list")
        self.assertNotIn("DOMAIN,installers.lmstudio.ai", built["AI-Kelee.list"])
        self.assertIsNone(first_hit(built, "lmstudio.ai"))
        # A Kelee suffix over the host is exempt like an AI-Meta suffix.
        sources["kelee"] += "DOMAIN-SUFFIX,lmstudio.ai\n"
        built = generator.build_rules(**sources)
        self.assertEqual(first_hit(built, "installers.lmstudio.ai"), "HighTraffic.list")
        self.assertEqual(first_hit(built, "lmstudio.ai"), "AI-Kelee.list")
        # HighTraffic must still never capture an AI rule: a suffix on the download host itself wins.
        host = CURSOR_EXTRA[1].split(",", 1)[1]
        sources = valid_sources()
        sources["meta_ai"] += f"DOMAIN-SUFFIX,{host}\n"
        warnings = []
        built = generator.build_rules(**sources, warnings=warnings)
        self.assertEqual(first_hit(built, host), "AI-Meta.list")
        self.assertNotIn(CURSOR_EXTRA[1], built["HighTraffic.list"])
        self.assertIn(f"HighTraffic: dropped {CURSOR_EXTRA[1]}; it would capture AI rule DOMAIN-SUFFIX,{host}",
                      warnings)

    def test_same_name_ai_suffix_under_a_parent_suffix_is_absorbed_and_the_host_moves(self):
        sources = valid_sources()
        sources["meta_ai"] += "DOMAIN-SUFFIX,downloads.claude.ai\n"
        warnings = []
        built = generator.build_rules(**sources, warnings=warnings)
        self.assertNotIn("DOMAIN-SUFFIX,downloads.claude.ai", built["AI-Meta.list"])
        self.assertEqual(first_hit(built, "downloads.claude.ai"), "HighTraffic.list")
        self.assertEqual(first_hit(built, "child.downloads.claude.ai"), "AI-Meta.list")
        self.assertFalse(any("downloads.claude.ai" in item for item in warnings), warnings)
        self.assertEqual(built, generator.build_rules(**valid_sources()))

    def test_broad_high_traffic_suffix_over_a_moved_host_is_still_dropped(self):
        host = CURSOR_EXTRA[1].split(",", 1)[1]
        sources = valid_sources()
        sources["meta_youtube"] += "DOMAIN-SUFFIX,s3.us-east-1.amazonaws.com\n"
        warnings = []
        built = generator.build_rules(**sources, warnings=warnings)
        self.assertNotIn("DOMAIN-SUFFIX,s3.us-east-1.amazonaws.com", built["HighTraffic.list"])
        self.assertIn(f"HighTraffic: dropped DOMAIN-SUFFIX,s3.us-east-1.amazonaws.com; it would capture AI rule "
                      f"{CURSOR_EXTRA[1]}", warnings)
        for domain in ("s3.us-east-1.amazonaws.com", "other.s3.us-east-1.amazonaws.com",
                       "other-binaries.s3.us-east-1.amazonaws.com"):
            with self.subTest(domain=domain):
                self.assertNotEqual(first_hit(built, domain), "HighTraffic.list")
        self.assertEqual(first_hit(built, host), "HighTraffic.list")
        self.assertEqual(built["HighTraffic.list"], generator.build_rules(**valid_sources())["HighTraffic.list"])

    def test_reconcile_does_not_modify_its_candidates(self):
        candidates = {
            "HighTraffic.list": {"DOMAIN,downloads.claude.ai", CURSOR_EXTRA[1], "DOMAIN-SUFFIX,twitch.tv"},
            "AI-Meta.list": {"DOMAIN-SUFFIX,claude.ai", CURSOR_EXTRA[1]},
            "AI-Kelee.list": {CURSOR_EXTRA[1], "DOMAIN,standalone.example.invalid"},
            "GitHub.list": {"DOMAIN-SUFFIX,github.com"},
            "Google.list": {"DOMAIN-SUFFIX,google.com"},
        }
        before = {name: set(rules) for name, rules in candidates.items()}
        result = generator.reconcile(candidates, [])
        self.assertEqual(candidates, before)
        self.assertEqual(result["HighTraffic.list"], before["HighTraffic.list"])
        self.assertEqual(result["AI-Meta.list"], {"DOMAIN-SUFFIX,claude.ai"})
        self.assertEqual(result["AI-Kelee.list"], {"DOMAIN,standalone.example.invalid"})
        generator.verify_invariants(result)

    def test_download_hosts_stay_in_ai_when_high_traffic_cannot_be_rebuilt(self):
        pre_migration = {"HighTraffic.list": set(PRE_MIGRATION_HIGH_TRAFFIC)}
        cases = (
            ("source failed, previous kept", None, pre_migration, "kept", "source unavailable"),
            ("source failed, nothing to keep", None, {}, "missing", "source unavailable"),
            ("count check failed, previous kept", 10_000, pre_migration, "kept", "too few rules"),
            ("count check failed, nothing to keep", 10_000, {}, "missing", "too few rules"),
        )
        for label, minimum, previous, state, reason in cases:
            with self.subTest(case=label):
                sources = valid_sources()
                if minimum is None:
                    sources["meta_youtube"] = None
                with patch.dict(generator.MIN_RULES, {"HighTraffic.list": minimum or 50}):
                    rules, status, failures = generator.build_lists(sources, previous, [])
                self.assertEqual(set(failures), {"HighTraffic.list"})
                self.assertIn(reason, failures["HighTraffic.list"])
                self.assertEqual(status["HighTraffic.list"], state)
                self.assertEqual(status["AI-Meta.list"], "built")
                self.assert_download_hosts_hit(rules, "AI-Meta.list")
                self.assertIn(CURSOR_EXTRA[1], rules["AI-Meta.list"])
                generator.verify_invariants(rules)

    def test_high_traffic_minimum_ignores_the_download_hosts(self):
        baseline = generator.build_rules(**valid_sources())["HighTraffic.list"]
        others = len(set(baseline) - set(DOWNLOAD_RULES))
        synthetic = [line for line in YOUTUBE_CORE if line.endswith(".example.invalid")]
        minimum = generator.MIN_RULES["HighTraffic.list"]
        for count, state in ((minimum - 1, "kept"), (minimum, "built")):
            with self.subTest(count=count):
                removed = set(synthetic[:others - count])
                self.assertEqual(len(removed), others - count)
                sources = valid_sources()
                sources["meta_youtube"] = source_text(line for line in YOUTUBE_CORE if line not in removed)
                rules, status, failures = generator.build_lists(
                    sources, {"HighTraffic.list": set(PRE_MIGRATION_HIGH_TRAFFIC)}, [])
                self.assertEqual(status["HighTraffic.list"], state)
                if state == "kept":
                    self.assertIn(f"too few rules after cross-list deduplication ({count})",
                                  failures["HighTraffic.list"])
                    self.assertEqual(set(rules["HighTraffic.list"]), set(PRE_MIGRATION_HIGH_TRAFFIC))
                    self.assertGreaterEqual(count + len(DOWNLOAD_RULES), minimum)
                else:
                    self.assertNotIn("HighTraffic.list", failures)
                    self.assertEqual(len(set(rules["HighTraffic.list"]) - set(DOWNLOAD_RULES)), count)

    def test_kept_pre_migration_ai_meta_loses_download_hosts_to_rebuilt_high_traffic(self):
        sources = valid_sources()
        sources["meta_cursor"] = None
        warnings = []
        rules, status, failures = generator.build_lists(
            sources, {"AI-Meta.list": set(PRE_MIGRATION_AI_META)}, warnings)
        self.assertEqual(set(failures), {"AI-Meta.list"})
        self.assertEqual(status["AI-Meta.list"], "kept")
        self.assertEqual(status["HighTraffic.list"], "built")
        self.assert_download_hosts_hit(rules, "HighTraffic.list")
        self.assertNotIn(CURSOR_EXTRA[1], rules["AI-Meta.list"])
        self.assertEqual(set(rules["AI-Meta.list"]), set(PRE_MIGRATION_AI_META) - {CURSOR_EXTRA[1]})
        self.assertIn("AI-Meta.list: previous version kept; removed 1 rules now owned by another list", warnings)

    def write_pre_migration(self, output):
        output.mkdir(parents=True)
        for name, text in PRE_MIGRATION_FILES.items():
            (output / name).write_text(text, encoding="utf-8")

    def test_pre_migration_files_are_rewritten_with_the_split_and_new_headers(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            self.write_pre_migration(output)
            report = generator.update(output, FixtureFetch())
            self.assertTrue(report.ok)
            self.assert_download_hosts_hit(report.rules, "HighTraffic.list")
            high = (output / "HighTraffic.list").read_text(encoding="utf-8")
            ai_meta = (output / "AI-Meta.list").read_text(encoding="utf-8")
            self.assertIn("# Additions: reviewed AI download hosts (moved out of AI-Meta / AI-Kelee).\n", high)
            self.assertIn("# Change: other entries already in AI-Meta / AI-Kelee are left there.\n", high)
            for rule in DOWNLOAD_RULES:
                self.assertIn(rule + "\n", high.split("\n\n", 1)[1])
            self.assertNotIn(CURSOR_EXTRA[1], ai_meta)
            self.assertNotIn("exact download host", ai_meta)
            self.assertIn(AI_META_DOWNLOAD_HEADER, ai_meta)

    def test_high_traffic_fallback_keeps_the_pre_migration_files_routing(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            self.write_pre_migration(output)
            before = (output / "HighTraffic.list").read_bytes()
            fetch = FixtureFetch()
            fetch.responses[next(url for url in fetch.responses if url.endswith("/youtube.list"))] = \
                generator.RuleError("fixture download failed")
            report = generator.update(output, fetch)
            self.assertEqual(set(report.failures), {"HighTraffic.list"})
            self.assertEqual(report.status["HighTraffic.list"], "kept")
            self.assertEqual((output / "HighTraffic.list").read_bytes(), before)
            self.assert_download_hosts_hit(report.rules, "AI-Meta.list")
            header, body = (output / "AI-Meta.list").read_text(encoding="utf-8").split("\n\n", 1)
            self.assertIn(CURSOR_EXTRA[1] + "\n", body)
            self.assertIn(AI_META_DOWNLOAD_HEADER, header + "\n")


class FetchTextTests(OfflineTestCase):
    def test_kelee_request_uses_the_compatible_loon_user_agent(self):
        content = b"DOMAIN,example.invalid\n"
        response = subprocess.CompletedProcess([], 0, stdout=content, stderr=b"")
        with patch.object(generator.subprocess, "run", return_value=response) as run:
            self.assertEqual(generator.fetch_text(generator.KELEE_URL), content.decode())
        command = run.call_args.args[0]
        self.assertEqual(command[-1], generator.KELEE_URL)
        self.assertEqual(command.count("--user-agent"), 1)
        self.assertEqual(
            command[command.index("--user-agent") + 1],
            "Loon/1005 CFNetwork/3860.600.31 Darwin/25.0.0",
        )

    def test_only_the_exact_kelee_entrypoint_gets_the_loon_identity(self):
        urls = (
            generator.META_HEAD,
            f"{generator.META_RAW}/{REVISION}/geo/geosite/classical/anthropic.list",
            "https://example.invalid/Tool/Loon/Lsr/AI.lsr",
            generator.KELEE_URL + "?fixture=example.invalid",
        )
        response = subprocess.CompletedProcess([], 0, stdout=b"fixture", stderr=b"")
        for url in urls:
            with self.subTest(source=url.rsplit("/", 1)[-1]):
                with patch.object(generator.subprocess, "run", return_value=response) as run:
                    generator.fetch_text(url)
                command = run.call_args.args[0]
                self.assertEqual(command[-1], url)
                self.assertEqual(command.count("--user-agent"), 1)
                self.assertEqual(command[command.index("--user-agent") + 1], "loon-ai-rules/1")

    def test_failed_curl_responses_report_the_source_without_response_contents(self):
        for url, source in ((generator.KELEE_URL, "Kelee"), (generator.META_HEAD, "MetaCubeX")):
            for code in (22, 28):
                with self.subTest(source=source, code=code):
                    response = subprocess.CompletedProcess(
                        [], code, stdout=b"DOMAIN,example.invalid\n",
                        stderr=b"fixture transport detail: example.invalid",
                    )
                    with patch.object(generator.subprocess, "run", return_value=response):
                        with self.assertRaises(generator.RuleError) as caught:
                            generator.fetch_text(url)
                    self.assertEqual(
                        str(caught.exception),
                        f"{source}: public upstream download failed (curl {code})",
                    )
                    self.assertNotIn("example.invalid", str(caught.exception))

    def test_successful_transport_with_non_utf8_content_is_rejected(self):
        response = subprocess.CompletedProcess([], 0, stdout=b"\xff\xfe", stderr=b"")
        with patch.object(generator.subprocess, "run", return_value=response):
            with self.assertRaisesRegex(generator.RuleError, "not UTF-8"):
                generator.fetch_text(generator.KELEE_URL)

    def test_process_timeout_and_launch_failure_are_not_converted_to_content(self):
        failures = (subprocess.TimeoutExpired("fixture download", 70), OSError("fixture launch failure"))
        for error in failures:
            with self.subTest(error=type(error).__name__):
                with patch.object(generator.subprocess, "run", side_effect=error):
                    with self.assertRaises(type(error)) as caught:
                        generator.fetch_text(generator.KELEE_URL)
                self.assertIs(caught.exception, error)


class BrowserTlsTests(OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.get = Mock(side_effect=AssertionError("browser TLS requests require a fixture"))
        module = patch.dict(sys.modules, {"curl_cffi": SimpleNamespace(get=self.get)})
        module.start()
        self.addCleanup(module.stop)

    def serve(self, chunks, status=200):
        def request(_url, **options):
            for chunk in chunks:
                self.assertEqual(options["content_callback"](chunk), len(chunk))
            return SimpleNamespace(status_code=status)

        self.get.side_effect = request

    def test_kelee_uses_loon_headers_with_safari_tls_and_returns_streamed_content(self):
        chunks = (b"DOMAIN,", b"example.invalid\n")
        self.serve(chunks)
        self.assertEqual(generator.fetch_kelee_with_browser_tls(), "DOMAIN,example.invalid\n")
        self.get.assert_called_once()
        self.assertEqual(self.get.call_args.args, (generator.KELEE_URL,))
        options = self.get.call_args.kwargs
        self.assertEqual(options["impersonate"], "safari_ios")
        self.assertIs(options["default_headers"], False)
        self.assertEqual(options["headers"], {
            "User-Agent": "Loon/1005 CFNetwork/3860.600.31 Darwin/25.0.0",
            "Accept": "*/*",
        })
        self.assertEqual(options["timeout"], 60)
        self.assertEqual(options["max_redirects"], 3)

    def test_only_the_exact_kelee_entrypoint_switches_transport(self):
        self.serve((b"DOMAIN,example.invalid\n",))
        urls = (
            generator.META_HEAD,
            f"{generator.META_RAW}/{REVISION}/geo/geosite/classical/anthropic.list",
            "https://example.invalid/Tool/Loon/Lsr/AI.lsr",
            generator.KELEE_URL + "?fixture=example.invalid",
            generator.KELEE_URL + "/",
        )
        with patch.object(generator, "fetch_text", return_value="fixture curl") as curl:
            self.assertEqual(
                generator.fetch_with_browser_tls(generator.KELEE_URL),
                "DOMAIN,example.invalid\n",
            )
            curl.assert_not_called()
            for url in urls:
                with self.subTest(source=url.rsplit("/", 1)[-1]):
                    self.assertEqual(generator.fetch_with_browser_tls(url), "fixture curl")
                    curl.assert_called_with(url)
            self.assertEqual(curl.call_count, len(urls))
        self.get.assert_called_once()

    def test_source_at_the_size_limit_is_accepted(self):
        self.serve((b"x" * 1_000_000, b"y" * 1_000_000))
        self.assertEqual(generator.fetch_kelee_with_browser_tls(), "x" * 1_000_000 + "y" * 1_000_000)

    def test_oversized_stream_is_aborted_and_rejected_even_if_transport_returns(self):
        for transport_raises in (False, True):
            with self.subTest(transport_raises=transport_raises):
                accepted = []

                def request(_url, **options):
                    receive = options["content_callback"]
                    accepted.append(receive(b"x" * 1_000_000))
                    accepted.append(receive(b"y" * 1_000_000))
                    accepted.append(receive(b"z"))
                    if transport_raises:
                        raise RuntimeError("fixture callback aborted: example.invalid")
                    return SimpleNamespace(status_code=200)

                self.get.side_effect = request
                with self.assertRaisesRegex(generator.RuleError, "^Kelee: source is too large$"):
                    generator.fetch_kelee_with_browser_tls()
                self.assertEqual(accepted, [1_000_000, 1_000_000, 0])

    def test_non_success_status_is_rejected_without_response_contents(self):
        for status in (204, 301, 403, 500):
            with self.subTest(status=status):
                self.serve((b"fixture response body: example.invalid",), status)
                with self.assertRaises(generator.RuleError) as caught:
                    generator.fetch_kelee_with_browser_tls()
                self.assertEqual(
                    str(caught.exception),
                    f"Kelee: public upstream download failed (HTTP {status})",
                )
                self.assertNotIn("example.invalid", str(caught.exception))

    def test_browser_challenges_are_rejected_without_response_contents(self):
        for status in (200, 403):
            for marker in (b"/cdn-cgi/challenge-platform", b"cf-chl-fixture"):
                with self.subTest(status=status, marker=marker):
                    self.serve((b"<html>fixture: example.invalid ", marker, b"</html>"), status)
                    with self.assertRaisesRegex(generator.RuleError, "browser challenge") as caught:
                        generator.fetch_kelee_with_browser_tls()
                    self.assertNotIn("example.invalid", str(caught.exception))
                    self.assertNotIn(marker.decode(), str(caught.exception))

    def test_non_utf8_content_is_rejected(self):
        self.serve((b"DOMAIN,example.invalid\n", b"\xff\xfe"))
        with self.assertRaisesRegex(generator.RuleError, "^Kelee: public upstream is not UTF-8$"):
            generator.fetch_kelee_with_browser_tls()

    def test_transport_failures_are_rejected_without_exception_details(self):
        for error_type in (TimeoutError, OSError, RuntimeError):
            with self.subTest(error_type=error_type.__name__):
                self.get.side_effect = error_type("fixture transport details: example.invalid")
                with self.assertRaises(generator.RuleError) as caught:
                    generator.fetch_kelee_with_browser_tls()
                self.assertEqual(
                    str(caught.exception),
                    f"Kelee: browser TLS transport failed ({error_type.__name__})",
                )
                self.assertNotIn("example.invalid", str(caught.exception))
                self.assertTrue(caught.exception.__suppress_context__)

    def test_missing_optional_dependency_is_rejected(self):
        with patch.dict(sys.modules, {"curl_cffi": None}):
            with self.assertRaisesRegex(generator.RuleError, "requires the pinned curl_cffi dependency"):
                generator.fetch_kelee_with_browser_tls()
        self.get.assert_not_called()


class FetchSourcesTests(OfflineTestCase):
    def test_all_three_meta_files_are_pinned_to_the_same_single_head_lookup(self):
        fetch = FixtureFetch()
        sources, revision = generator.fetch_sources(fetch)
        self.assertEqual(revision, REVISION)
        self.assertEqual(sources, valid_sources())
        self.assertEqual(fetch.calls, list(fetch.responses))
        self.assertEqual(fetch.calls.count(generator.META_HEAD), 1)
        self.assertTrue(all(f"/{REVISION}/" in url for url in fetch.calls[1:9]))
        self.assertEqual(fetch.calls[9], generator.KELEE_URL)

    def test_invalid_revision_responses_stop_before_rule_downloads(self):
        invalid = ("not json", "{}", "null", "[]", '{"sha": null}', '{"sha": 7}',
                   json.dumps({"sha": "main"}), json.dumps({"sha": "a" * 39}), json.dumps({"sha": "g" * 40}))
        for response in invalid:
            with self.subTest(response=response):
                fetch = FixtureFetch()
                fetch.responses[generator.META_HEAD] = response
                with self.assertRaises(generator.RuleError):
                    generator.fetch_sources(fetch)
                self.assertEqual(fetch.calls, [generator.META_HEAD])


class UpdateTests(OfflineTestCase):
    def test_every_output_file_has_the_validated_rules_and_matching_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            rules, changed = generator.update(output, FixtureFetch())
            self.assertTrue(changed)
            self.assertEqual(set(path.name for path in output.iterdir()), set(generator.OUTPUT_NAMES))
            self.assertNotIn("Claude.list", {path.name for path in output.iterdir()})
            self.assertNotIn("Cursor.list", {path.name for path in output.iterdir()})
            for name, lines in rules.items():
                with self.subTest(output=name):
                    text = (output / name).read_text(encoding="utf-8")
                    body = source_text(lines)
                    self.assertEqual(text.split("\n\n", 1)[1], body)
                    self.assertIn(f"# Rules: {len(lines)}\n", text)
                    self.assertIn(f"# Content SHA-256: {hashlib.sha256(body.encode()).hexdigest()}\n", text)
                    self.assertNotIn("\r", text)
                    self.assertIn("# Attribution:", text)
                    if name == "AI-Kelee.list":
                        self.assertIn(generator.KELEE_URL, text)
                        self.assertIn("CC BY-NC-SA 4.0", text)
                    elif name == "HighTraffic.list":
                        for upstream in ("youtube", "twitch", "tiktok", "github"):
                            self.assertIn(f"/{REVISION}/geo/geosite/classical/{upstream}.list", text)
                        self.assertIn("#high-traffic", text)
                        self.assertIn("# Additions: reviewed AI download hosts (moved out of AI-Meta / AI-Kelee).\n"
                                      "# https://github.com/lich13/loon-ai-rules#ai-download-hosts\n", text)
                        self.assertNotIn("# Change: entries already in AI-Meta", text)
                    elif name == "GitHub.list":
                        self.assertIn(f"/{REVISION}/geo/geosite/classical/github.list", text)
                    elif name == "Google.list":
                        self.assertIn(f"/{REVISION}/geo/geosite/classical/google.list", text)
                    else:
                        self.assertIn(f"/{REVISION}/", text)
                        self.assertIn("/anthropic.list", text)
                        self.assertIn(f"/{REVISION}/geo/geosite/classical/cursor.list", text)
                        self.assertNotIn("/xai.list", text)
                        self.assertIn("# Compatibility:", text)
                        self.assertIn("https://github.com/lich13/loon-ai-rules#claude-compatibility", text)
                        self.assertIn("# Additions: merge Cursor (hosted computers).\n", text)
                        self.assertIn(AI_META_DOWNLOAD_HEADER, text)
                        self.assertNotIn("exact download host", text)
            self.assertEqual([path.name for path in Path(temporary).iterdir()], ["rules"])

    def test_regeneration_keeps_compatibility_rules_when_upstream_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            generator.update(output, FixtureFetch())
            sources = valid_sources()
            sources["meta_claude"] += "DOMAIN,refreshed-core.example.invalid\n"
            _, changed = generator.update(output, FixtureFetch(sources, NEXT_REVISION))
            self.assertTrue(changed)
            text = (output / "AI-Meta.list").read_text(encoding="utf-8")
            body = text.split("\n\n", 1)[1].splitlines()
            self.assertIn("DOMAIN,refreshed-core.example.invalid", body)
            self.assertIn(f"/{NEXT_REVISION}/", text)
            self.assertIn("/anthropic.list", text)
            for rule in CLAUDE_COMPATIBILITY_RULES:
                with self.subTest(rule=rule):
                    self.assertEqual(body.count(rule), 1)
            self.assertFalse((output / "Claude.list").exists())
            self.assertEqual([path.name for path in Path(temporary).iterdir()], ["rules"])

    def test_every_artifact_is_ready_before_the_first_destination_replacement(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            expected = generator.build_rules(**valid_sources())
            replacements = []
            real_replace = generator.os.replace

            def replace(source, destination):
                source, destination = Path(source), Path(destination)
                if not replacements:
                    self.assertEqual({path.name for path in source.parent.iterdir()}, set(generator.OUTPUT_NAMES))
                    for name, lines in expected.items():
                        self.assertEqual((source.parent / name).read_text().split("\n\n", 1)[1], source_text(lines))
                self.assertEqual(destination.parent, output)
                replacements.append(destination.name)
                real_replace(source, destination)

            with patch.object(generator.os, "replace", side_effect=replace):
                generator.update(output, FixtureFetch())
            self.assertEqual(replacements, list(generator.OUTPUT_NAMES))

    def assert_isolated_failure(self, fetch_or_sources, expected_failed, call=None):
        """A failing list keeps its published file; every other list is still updated."""
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            generator.update(output, FixtureFetch())
            for name in generator.OUTPUT_NAMES:  # mark every file so the test sees which ones were rewritten
                path = output / name
                path.write_text(path.read_text() + "DOMAIN,old-marker-" + name.lower().replace(".", "-") + ".invalid\n")
            before = snapshot(output)
            fetch = fetch_or_sources if callable(fetch_or_sources) else FixtureFetch(fetch_or_sources)
            report = call(output, fetch) if call else generator.update(output, fetch)
            self.assertEqual(set(report.failures), set(expected_failed))
            self.assertFalse(report.ok)
            after = snapshot(output)
            for name in generator.OUTPUT_NAMES:
                with self.subTest(output=name):
                    if name in expected_failed:
                        self.assertEqual(report.status[name], "kept")
                        self.assertIn("keeping the previous version", report.failures[name])
                        self.assertEqual(after[name], before[name])
                    else:
                        self.assertEqual(report.status[name], "built")
                        self.assertNotIn(b"old-marker", after[name][0])
            self.assertEqual([path.name for path in Path(temporary).iterdir()], ["rules"])
            return report

    def test_one_source_failing_keeps_its_old_file_while_others_update(self):
        dependants = {
            "meta": generator.OUTPUT_NAMES[:1] + ("AI-Meta.list", "GitHub.list", "Google.list"),
            "category-ai-!cn.list": ("AI-Meta.list",),
            "anthropic.list": ("AI-Meta.list",),
            "cursor.list": ("AI-Meta.list",),
            "youtube.list": ("HighTraffic.list",),
            "twitch.list": ("HighTraffic.list",),
            "tiktok.list": ("HighTraffic.list",),
            "github.list": ("HighTraffic.list", "GitHub.list"),
            "google.list": ("Google.list",),
            "AI.lsr": ("AI-Kelee.list",),
        }
        for failed_url in FixtureFetch().responses:
            key = failed_url.rsplit("/", 1)[-1]
            with self.subTest(source=key):
                fetch = FixtureFetch()
                fetch.responses[failed_url] = generator.RuleError("fixture download failed")
                report = self.assert_isolated_failure(fetch, dependants[key])
                self.assertTrue(report.download_errors)
                for name in dependants[key]:
                    self.assertIn("source unavailable", report.failures[name])

    def test_download_timeout_and_io_failure_only_affect_their_list(self):
        for error in (subprocess.TimeoutExpired("fixture download", 1), OSError("fixture transport failure")):
            with self.subTest(error=type(error).__name__):
                fetch = FixtureFetch()
                fetch.responses[generator.KELEE_URL] = error
                self.assert_isolated_failure(fetch, ("AI-Kelee.list",))

    def test_curl_failure_at_each_source_only_affects_its_lists(self):
        for failed_url in (generator.KELEE_URL, FixtureFetch().responses.__iter__().__next__()):
            with self.subTest(source=failed_url.rsplit("/", 1)[-1]):
                fetch = FixtureFetch()

                def download(command, **_kwargs):
                    url = command[-1]
                    content = fetch(url).encode("utf-8")
                    return subprocess.CompletedProcess(
                        command, 22 if url == failed_url else 0,
                        stdout=content, stderr=b"fixture transport detail: example.invalid",
                    )

                def call(output, _fetch):
                    with patch.object(generator.subprocess, "run", side_effect=download):
                        return generator.update(output, generator.fetch_text)

                expected = ("AI-Kelee.list",) if failed_url == generator.KELEE_URL else (
                    "HighTraffic.list", "AI-Meta.list", "GitHub.list", "Google.list")
                self.assert_isolated_failure(fetch, expected, call)

    def test_broken_source_keeps_old_list_and_publishes_the_rest(self):
        cases = []
        missing_claude = valid_sources()
        missing_claude["meta_claude"] = source_text(CLAUDE_CORE[1:])
        cases.append((missing_claude, ("AI-Meta.list",)))
        missing_cursor = valid_sources()
        missing_cursor["meta_cursor"] = source_text(CURSOR_CORE[:-1])
        cases.append((missing_cursor, ("AI-Meta.list",)))
        collapsed_google = valid_sources()
        collapsed_google["meta_google"] = source_text(GOOGLE_SITE[:8])
        cases.append((collapsed_google, ("Google.list",)))
        html = valid_sources()
        html["meta_youtube"] = "<html>\n" * 50 + html["meta_youtube"][:200]
        cases.append((html, ("HighTraffic.list",)))
        for source, outputs in (("meta_ai", ("AI-Meta.list",)), ("meta_claude", ("AI-Meta.list",)),
                                ("meta_cursor", ("AI-Meta.list",)), ("meta_youtube", ("HighTraffic.list",)),
                                ("meta_twitch", ("HighTraffic.list",)), ("meta_tiktok", ("HighTraffic.list",)),
                                ("meta_github", ("HighTraffic.list", "GitHub.list")),
                                ("meta_google", ("Google.list",)), ("kelee", ("AI-Kelee.list",))):
            empty = valid_sources()
            empty[source] = ""
            cases.append((empty, outputs))
        for index, (sources, expected) in enumerate(cases):
            with self.subTest(fixture=index, expected=expected):
                self.assert_isolated_failure(sources, expected)

    def test_unknown_rule_is_skipped_and_every_list_is_still_published(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            sources = valid_sources()
            sources["kelee"] += "IP-ASN,64512,no-resolve\nDOMAIN,new-supplement.example.invalid\n"
            report = generator.update(output, FixtureFetch(sources))
            self.assertTrue(report.ok)
            self.assertIn("DOMAIN,new-supplement.example.invalid", report.rules["AI-Kelee.list"])
            self.assertTrue(any("skipped IP-ASN,64512,no-resolve" in item for item in report.warnings))
            self.assertEqual({path.name for path in output.iterdir()}, set(generator.OUTPUT_NAMES))

    def test_kept_list_drops_rules_that_now_belong_to_an_earlier_list(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            generator.update(output, FixtureFetch())
            google = output / "Google.list"
            google.write_text(google.read_text() + "DOMAIN-SUFFIX,newly-ai.example.invalid\n")
            sources = valid_sources()
            sources["meta_ai"] += "DOMAIN-SUFFIX,newly-ai.example.invalid\n"
            sources["meta_google"] = ""
            report = generator.update(output, FixtureFetch(sources))
            self.assertEqual(report.status["Google.list"], "kept")
            text = google.read_text()
            self.assertNotIn("newly-ai.example.invalid", text)
            self.assertIn(generator.KEPT_NOTE, text)
            body = text.split("\n\n", 1)[1]
            self.assertIn(f"# Content SHA-256: {hashlib.sha256(body.encode()).hexdigest()}", text)
            self.assertIn("DOMAIN-SUFFIX,newly-ai.example.invalid", report.rules["AI-Meta.list"])
            generator.verify_invariants(report.rules)

    def test_failed_first_generation_publishes_the_other_lists(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            fetch = FixtureFetch()
            fetch.responses[generator.KELEE_URL] = generator.RuleError("fixture download failed")
            report = generator.update(output, fetch)
            self.assertEqual(report.status["AI-Kelee.list"], "missing")
            self.assertIn("no previous version", report.failures["AI-Kelee.list"])
            self.assertEqual({path.name for path in output.iterdir()},
                             set(generator.OUTPUT_NAMES) - {"AI-Kelee.list"})

    def test_staging_write_failure_preserves_every_existing_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            generator.update(output, FixtureFetch())
            before = snapshot(output)
            sources = valid_sources()
            sources["kelee"] += "DOMAIN,new-supplement.example.invalid\n"
            sources["meta_ai"] += "DOMAIN,new-provider.example.invalid\n"
            with patch.object(generator.os, "fsync", side_effect=[None, OSError("fixture staging write failed")]):
                with patch.object(generator.os, "replace", wraps=generator.os.replace) as replace:
                    with self.assertRaisesRegex(OSError, "fixture staging write failed"):
                        generator.update(output, FixtureFetch(sources))
                    replace.assert_not_called()
            self.assertEqual(snapshot(output), before)
            self.assertEqual([path.name for path in Path(temporary).iterdir()], ["rules"])

    def test_main_exits_2_and_writes_the_job_summary_on_partial_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            generator.update(output, FixtureFetch())
            summary = Path(temporary) / "summary.md"
            sources = valid_sources()
            sources["meta_google"] = ""
            sources["kelee"] += "IP-ASN,64512,no-resolve\n"
            argv = ["update_ai_rules.py", "--output", str(output)]
            with patch.object(sys, "argv", argv), patch.dict(generator.os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}), \
                    patch.object(generator, "fetch_text", FixtureFetch(sources)), \
                    patch("builtins.print") as printed:
                with self.assertRaises(SystemExit) as stopped:
                    generator.main()
            self.assertEqual(stopped.exception.code, 2)
            lines = [call.args[0] for call in printed.call_args_list]
            self.assertTrue(any(line.startswith("::error::Google.list") for line in lines))
            self.assertTrue(any(line.startswith("::warning::Kelee AI") for line in lines))
            text = summary.read_text()
            self.assertIn("沿用上次发布版本", text)
            self.assertIn("IP-ASN,64512", text)
            self.assertEqual(generator.annotation("warning", "a\nb%"), "::warning::a%0Ab%25")

    def test_identical_generation_does_not_rewrite_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            first, _ = generator.update(output, FixtureFetch())
            before = snapshot(output)
            with patch.object(generator.os, "replace") as replace:
                second, changed = generator.update(output, FixtureFetch())
            self.assertFalse(changed)
            self.assertEqual(first, second)
            replace.assert_not_called()
            self.assertEqual(snapshot(output), before)

    def test_upstream_revision_and_comment_changes_do_not_rewrite_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            generator.update(output, FixtureFetch())
            before = snapshot(output)
            sources = {name: "# a new source comment\n" + source_text(reversed(text.splitlines()))
                       for name, text in valid_sources().items()}
            with patch.object(generator.os, "replace") as replace:
                _, changed = generator.update(output, FixtureFetch(sources, NEXT_REVISION))
            self.assertFalse(changed)
            replace.assert_not_called()
            self.assertEqual(snapshot(output), before)

    def test_missing_artifact_is_repaired_as_a_complete_set(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "rules"
            generator.update(output, FixtureFetch())
            (output / "AI-Kelee.list").unlink()
            _, changed = generator.update(output, FixtureFetch())
            self.assertTrue(changed)
            self.assertEqual({path.name for path in output.iterdir()}, set(generator.OUTPUT_NAMES))

    def test_obsolete_claude_and_cursor_lists_are_removed_on_update(self):
        for obsolete in ("Claude.list", "Cursor.list"):
            with self.subTest(obsolete=obsolete):
                with tempfile.TemporaryDirectory() as temporary:
                    output = Path(temporary) / "rules"
                    generator.update(output, FixtureFetch())
                    stale = output / obsolete
                    stale.write_text("# obsolete fixture\nDOMAIN,stale.example.invalid\n", encoding="utf-8")
                    self.assertTrue(stale.is_file())
                    _, changed = generator.update(output, FixtureFetch())
                    self.assertTrue(changed)
                    self.assertFalse(stale.exists())
                    self.assertEqual({path.name for path in output.iterdir()}, set(generator.OUTPUT_NAMES))


if __name__ == "__main__":
    unittest.main()
