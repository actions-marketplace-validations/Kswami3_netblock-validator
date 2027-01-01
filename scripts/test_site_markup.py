"""Standard-library regression tests for static markup in site/index.html."""

from __future__ import annotations

import shlex
import unittest
from collections import defaultdict
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

INDEX_HTML = Path(__file__).resolve().parent.parent / "site" / "index.html"
EXPECTED_SITE_URL = "https://kswami3.github.io/netblock-validator/"
EXPECTED_INDEX_CONNECT_SRC = ("https://kswami3.github.io/robots.txt",)
EXPECTED_MISSING_CONNECT_SRC = ("'none'",)
EXPECTED_SHARED_CSP_DIRECTIVES: dict[str, tuple[str, ...]] = {
    "default-src": ("'none'",),
    "script-src": ("'self'",),
    "font-src": ("'self'",),
    "style-src": ("'self'",),
    "img-src": ("'self'",),
    "base-uri": ("'none'",),
    "form-action": ("'none'",),
}
EXPECTED_SCRIPTS = ("rules.js", "engine.js", "app.js")
LABELABLE_TAGS = frozenset(
    {"button", "input", "meter", "output", "progress", "select", "textarea"}
)
ARIA_LABEL_ATTRS = ("aria-labelledby",)
ARIA_ID_LIST_ATTRS = ("aria-describedby", "aria-controls")


@dataclass(frozen=True)
class ElementInfo:
    tag: str
    line: int
    labelable: bool


@dataclass(frozen=True)
class Reference:
    tag: str
    attr: str
    value: str
    line: int


@dataclass
class LabelInfo:
    line: int
    for_value: str | None
    has_for: bool
    has_wrapped_control: bool = False


@dataclass
class ScriptInfo:
    src: str | None
    has_defer: bool
    has_async: bool
    line: int
    inline_text: str = ""


def _is_labelable(tag: str, attr_map: dict[str, str | None]) -> bool:
    if tag not in LABELABLE_TAGS:
        return False
    if tag == "input":
        input_type = (attr_map.get("type") or "").strip().lower()
        return input_type != "hidden"
    return True


def _parse_csp_directives(policy: str) -> list[tuple[str, tuple[str, ...]]]:
    directives: list[tuple[str, tuple[str, ...]]] = []
    for raw_directive in policy.split(";"):
        tokens = raw_directive.strip().split()
        if not tokens:
            continue
        directives.append((tokens[0].lower(), tuple(tokens[1:])))
    return directives


class _MarkupParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.id_occurrences: list[tuple[str, ElementInfo]] = []
        self.elements_by_id: dict[str, list[ElementInfo]] = defaultdict(list)
        self.fragment_refs: list[Reference] = []
        self.labels: list[LabelInfo] = []
        self.aria_label_refs: list[Reference] = []
        self.aria_id_refs: list[Reference] = []
        self.scripts: list[ScriptInfo] = []
        self.csp_metas: list[Reference] = []
        self.canonical_links: list[Reference] = []
        self.og_url_metas: list[Reference] = []
        self.menu_attrs: dict[str, str | None] = {}
        self.nav_attrs: dict[str, str | None] = {}
        self.nav_follows_menu = False
        self.contribute_links: list[str] = []
        self._open_labels: list[LabelInfo] = []
        self._active_script: ScriptInfo | None = None
        self._in_menu_button = False
        self._last_tag_was_menu_close = False
        self._in_contribute = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        line, _ = self.getpos()
        attr_map = dict(attrs)
        is_labelable = _is_labelable(tag, attr_map)

        if "id" in attr_map:
            id_value = "" if attr_map["id"] is None else attr_map["id"]
            info = ElementInfo(tag=tag, line=line, labelable=is_labelable)
            self.id_occurrences.append((id_value, info))
            if id_value:
                self.elements_by_id[id_value].append(info)

        element_id = attr_map.get("id")
        if tag == "button":
            self._in_menu_button = element_id == "menu"
        if tag == "section":
            self._in_contribute = element_id == "contribute"
        elif tag == "a" and self._in_contribute:
            self.contribute_links.append(attr_map.get("href") or "")
        if element_id == "menu":
            self.menu_attrs = attr_map
        elif element_id == "navlinks":
            self.nav_attrs = attr_map
            self.nav_follows_menu = self._last_tag_was_menu_close
        self._last_tag_was_menu_close = False

        if is_labelable and self._open_labels:
            for open_label in self._open_labels:
                open_label.has_wrapped_control = True

        if tag == "label":
            label_info = LabelInfo(
                line=line,
                for_value=attr_map.get("for"),
                has_for="for" in attr_map,
            )
            self.labels.append(label_info)
            self._open_labels.append(label_info)

        for attr in ("href", "xlink:href"):
            value = attr_map.get(attr)
            if value is not None and value.lstrip().startswith("#"):
                self.fragment_refs.append(
                    Reference(tag=tag, attr=attr, value=value, line=line)
                )

        for attr in ARIA_LABEL_ATTRS:
            if attr in attr_map:
                self.aria_label_refs.append(
                    Reference(tag=tag, attr=attr, value=attr_map[attr] or "", line=line)
                )

        for attr in ARIA_ID_LIST_ATTRS:
            if attr in attr_map:
                self.aria_id_refs.append(
                    Reference(tag=tag, attr=attr, value=attr_map[attr] or "", line=line)
                )

        if tag == "script":
            defer_attr = attr_map.get("defer")
            has_defer = "defer" in attr_map and (
                defer_attr is None or defer_attr.lower() in ("", "defer")
            )
            script_info = ScriptInfo(
                src=attr_map.get("src"),
                has_defer=has_defer,
                has_async="async" in attr_map,
                line=line,
            )
            self.scripts.append(script_info)
            self._active_script = script_info

        if tag == "meta":
            http_equiv = (attr_map.get("http-equiv") or "").strip().lower()
            if http_equiv == "content-security-policy":
                self.csp_metas.append(
                    Reference(
                        tag=tag,
                        attr="content",
                        value=attr_map.get("content") or "",
                        line=line,
                    )
                )
            prop = (attr_map.get("property") or "").strip().lower()
            if prop == "og:url":
                self.og_url_metas.append(
                    Reference(
                        tag=tag,
                        attr="content",
                        value=attr_map.get("content") or "",
                        line=line,
                    )
                )

        if tag == "link":
            rel_tokens = (attr_map.get("rel") or "").lower().split()
            if "canonical" in rel_tokens:
                self.canonical_links.append(
                    Reference(
                        tag=tag,
                        attr="href",
                        value=attr_map.get("href") or "",
                        line=line,
                    )
                )

    def handle_endtag(self, tag: str) -> None:
        if tag == "label" and self._open_labels:
            self._open_labels.pop()
        if tag == "script":
            self._active_script = None
        if tag == "section":
            self._in_contribute = False
        self._last_tag_was_menu_close = tag == "button" and self._in_menu_button
        if self._last_tag_was_menu_close:
            self._in_menu_button = False

    def handle_data(self, data: str) -> None:
        if self._active_script is not None:
            self._active_script.inline_text += data


class SiteMarkupTests(unittest.TestCase):
    doc: _MarkupParser

    @classmethod
    def setUpClass(cls) -> None:
        if not INDEX_HTML.is_file():
            raise FileNotFoundError(f"Expected site markup file at {INDEX_HTML}")
        parser = _MarkupParser()
        parser.feed(INDEX_HTML.read_text(encoding="utf-8"))
        parser.close()
        cls.doc = parser

    def _assert_csp_policy(
        self,
        doc: _MarkupParser,
        expected_connect_src: tuple[str, ...],
        page_label: str,
    ) -> None:
        self.assertEqual(len(doc.csp_metas), 1, f"CSP meta count in {page_label}")
        self.assertCountEqual(
            _parse_csp_directives(doc.csp_metas[0].value),
            [
                *EXPECTED_SHARED_CSP_DIRECTIVES.items(),
                ("connect-src", expected_connect_src),
            ],
            page_label,
        )

    def test_missing_page(self) -> None:
        missing_html = INDEX_HTML.with_name("404.html")
        text = missing_html.read_text(encoding="utf-8")
        page = _MarkupParser()
        page.feed(text)
        page.close()
        self._assert_csp_policy(
            page,
            EXPECTED_MISSING_CONNECT_SRC,
            str(missing_html),
        )
        self.assertIn('name="robots" content="noindex"', text)
        self.assertIn('href="/netblock-validator/"', text)

    def test_unique_ids(self) -> None:
        self.assertTrue(
            self.doc.id_occurrences,
            f"No id attributes were found in {INDEX_HTML}.",
        )

        invalid_ids = [
            f"<{info.tag}> at line {info.line} has invalid id {id_value!r}"
            for id_value, info in self.doc.id_occurrences
            if not id_value or any(ch.isspace() for ch in id_value)
        ]
        self.assertEqual(
            invalid_ids,
            [],
            "Found empty or whitespace-containing id attributes:\n"
            + "\n".join(invalid_ids),
        )

        duplicates = [
            f"id {id_value!r} defined {len(elements)} times "
            f"(lines {', '.join(str(el.line) for el in elements)})"
            for id_value, elements in self.doc.elements_by_id.items()
            if len(elements) > 1
        ]
        self.assertEqual(
            duplicates,
            [],
            "Found duplicate id attributes:\n" + "\n".join(duplicates),
        )

    def test_fragment_references(self) -> None:
        self.assertTrue(
            self.doc.fragment_refs,
            f"No in-document fragment references were found in {INDEX_HTML}.",
        )

        broken: list[str] = []
        for ref in self.doc.fragment_refs:
            if not ref.value.startswith("#") or len(ref.value) == 1:
                broken.append(
                    f"<{ref.tag} {ref.attr}={ref.value!r}> at line {ref.line} "
                    "has an empty or malformed fragment reference"
                )
                continue
            target_id = ref.value[1:]
            if target_id not in self.doc.elements_by_id:
                broken.append(
                    f"<{ref.tag} {ref.attr}={ref.value!r}> at line {ref.line} "
                    f"references missing id {target_id!r}"
                )

        self.assertEqual(
            broken,
            [],
            "Found broken fragment references:\n" + "\n".join(broken),
        )

    def test_label_references(self) -> None:
        explicit_labels = [label for label in self.doc.labels if label.has_for]
        self.assertTrue(
            explicit_labels,
            f"No <label for=...> elements were found in {INDEX_HTML}.",
        )

        problems: list[str] = []
        for label in self.doc.labels:
            if label.has_for:
                target_id = label.for_value or ""
                if not target_id or any(ch.isspace() for ch in target_id):
                    problems.append(
                        f"<label for={label.for_value!r}> at line {label.line} "
                        "has an empty or invalid target id"
                    )
                    continue
                targets = self.doc.elements_by_id.get(target_id)
                if not targets:
                    problems.append(
                        f"<label for={target_id!r}> at line {label.line} "
                        f"references missing id {target_id!r}"
                    )
                elif not all(target.labelable for target in targets):
                    tags = ", ".join(f"<{target.tag}>" for target in targets)
                    problems.append(
                        f"<label for={target_id!r}> at line {label.line} "
                        f"targets non-labelable element {tags}"
                    )
            elif not label.has_wrapped_control:
                problems.append(
                    f"<label> at line {label.line} has no 'for' attribute "
                    "and does not wrap a labelable control"
                )

        for ref in self.doc.aria_label_refs:
            tokens = ref.value.split()
            if not tokens:
                problems.append(
                    f"<{ref.tag} {ref.attr}={ref.value!r}> at line {ref.line} "
                    "does not reference any id"
                )
                continue
            for target_id in tokens:
                if target_id not in self.doc.elements_by_id:
                    problems.append(
                        f"<{ref.tag} {ref.attr}={ref.value!r}> at line {ref.line} "
                        f"references missing id {target_id!r}"
                    )

        self.assertEqual(
            problems,
            [],
            "Found broken label references:\n" + "\n".join(problems),
        )

    def test_aria_id_references(self) -> None:
        self.assertTrue(
            self.doc.aria_id_refs,
            f"No ARIA ID reference attributes were found in {INDEX_HTML}.",
        )

        broken: list[str] = []
        for ref in self.doc.aria_id_refs:
            tokens = ref.value.split()
            if not tokens:
                broken.append(
                    f"<{ref.tag} {ref.attr}={ref.value!r}> at line {ref.line} "
                    "does not reference any id"
                )
                continue
            for target_id in tokens:
                if target_id not in self.doc.elements_by_id:
                    broken.append(
                        f"<{ref.tag} {ref.attr}={ref.value!r}> at line {ref.line} "
                        f"references missing id {target_id!r}"
                    )

        self.assertEqual(
            broken,
            [],
            "Found broken ARIA ID references:\n" + "\n".join(broken),
        )

    def test_ordered_deferred_local_scripts(self) -> None:
        actual_srcs = [script.src for script in self.doc.scripts]
        self.assertEqual(
            actual_srcs,
            list(EXPECTED_SCRIPTS),
            "Expected exactly the three local scripts in order "
            f"{list(EXPECTED_SCRIPTS)!r}, got {actual_srcs!r}.",
        )

        problems: list[str] = []
        for script in self.doc.scripts:
            if not script.has_defer:
                problems.append(
                    f"<script src={script.src!r}> at line {script.line} "
                    "must include the defer attribute"
                )
            if script.has_async:
                problems.append(
                    f"<script src={script.src!r}> at line {script.line} "
                    "must not use async because it breaks deferred load order"
                )
            if script.inline_text.strip():
                problems.append(
                    f"<script src={script.src!r}> at line {script.line} "
                    "must not contain inline script content"
                )

        self.assertEqual(
            problems,
            [],
            "Invalid script loading attributes:\n" + "\n".join(problems),
        )

    def test_csp_policy(self) -> None:
        self._assert_csp_policy(
            self.doc,
            EXPECTED_INDEX_CONNECT_SRC,
            str(INDEX_HTML),
        )

    def test_navigation_menu_markup(self) -> None:
        menu = self.doc.elements_by_id.get("menu", [])
        nav = self.doc.elements_by_id.get("navlinks", [])
        self.assertEqual(len(menu), 1)
        self.assertEqual(len(nav), 1)
        self.assertEqual(menu[0].tag, "button")
        self.assertIn("hidden", self.doc.menu_attrs)
        self.assertEqual(self.doc.menu_attrs.get("aria-expanded"), "false")
        self.assertEqual(self.doc.menu_attrs.get("aria-controls"), "navlinks")
        self.assertEqual(nav[0].tag, "nav")
        self.assertNotIn("hidden", self.doc.nav_attrs)
        self.assertTrue(
            self.doc.nav_follows_menu,
            "Expected #navlinks to immediately follow #menu",
        )

    def test_canonical_and_og_url_consistency(self) -> None:
        self.assertEqual(
            len(self.doc.canonical_links),
            1,
            "Expected exactly one <link rel='canonical'> tag, "
            f"found {len(self.doc.canonical_links)}.",
        )
        self.assertEqual(
            len(self.doc.og_url_metas),
            1,
            "Expected exactly one <meta property='og:url'> tag, "
            f"found {len(self.doc.og_url_metas)}.",
        )

        canonical = self.doc.canonical_links[0]
        og_url = self.doc.og_url_metas[0]
        self.assertEqual(
            canonical.value,
            og_url.value,
            f"Canonical href {canonical.value!r} (line {canonical.line}) "
            f"does not match og:url content {og_url.value!r} (line {og_url.line}).",
        )
        self.assertEqual(
            canonical.value,
            EXPECTED_SITE_URL,
            f"Expected canonical and og:url to be {EXPECTED_SITE_URL!r}, "
            f"got {canonical.value!r}.",
        )

    def test_contribute_starter_issues_link(self) -> None:
        target = ("https", "github.com", "/Kswami3/netblock-validator/issues")
        for href in self.doc.contribute_links:
            parts = urlsplit(href)
            q = parse_qs(parts.query, keep_blank_values=True).get("q", [])
            if (parts.scheme, parts.netloc, parts.path) == target and len(q) == 1:
                try:
                    tokens = shlex.split(q[0])
                except ValueError:
                    continue
                if set(tokens) == {"is:issue", "is:open", "label:good first issue"}:
                    return
        self.fail(f"No #contribute starter issues link: {self.doc.contribute_links!r}")


if __name__ == "__main__":
    unittest.main()
