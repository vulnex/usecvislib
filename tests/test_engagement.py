#
# VULNEX -Universal Security Visualization Library-
#
# File: test_engagement.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Engagement manifests: the pictures of one assessment and what they share [IV7.9]."""

import json
import re
import shutil
from pathlib import Path

import pytest

from usecvislib import utils
from usecvislib.engagement import Engagement, shared_references
from usecvislib.svgengine import html_export

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"
LOG4SHELL = TEMPLATES / "engagements" / "log4shell_response" / "engagement.toml"


def _refs(link):
    return sorted((r["picture"], r["id"]) for r in link["refs"])


class TestBundledEngagement:
    def test_validates_and_builds(self):
        engagement = Engagement(LOG4SHELL)
        assert engagement.validate() == []
        built = engagement.build()
        assert built["name"] == "Log4Shell response: payments-svc"
        assert [p["id"] for p in built["pictures"]] == ["dependencies", "attack_paths", "intrusion"]
        assert built["pictures"][0]["title"] == "How log4j-core gets in"
        for picture in built["pictures"]:
            assert picture["svg"].lstrip().startswith(("<svg", "<?xml"))
            assert picture["model"]["nodes"]
            assert set(picture) == {"id", "module", "title", "svg", "model"}  # the other scheme only for the page

    def test_builds_the_other_colour_scheme_for_the_page(self):
        for picture in Engagement(LOG4SHELL).build(schemes=True)["pictures"]:
            assert picture["scheme"] == "light"
            assert 'data-usv-theme="sv_dark"' in picture["other_svg"]

    def test_links_what_the_pictures_share(self):
        links = {link["key"]: link for link in Engagement(LOG4SHELL).build()["links"]}
        assert _refs(links["cve:CVE-2021-44228"]) == [
            ("attack_paths", "log4shell"),
            ("dependencies", "log4j-core"),
            ("intrusion", "T1190"),
        ]
        assert _refs(links["attack:T1190"]) == [("attack_paths", "exploit_log4shell"), ("intrusion", "T1190")]
        assert _refs(links["label:payments-svc"]) == [
            ("attack_paths", "payments_svc"),
            ("dependencies", "payments-svc"),
        ]
        # Only what two pictures share; edges count by their own text, not the ids they join
        assert all(len({r["picture"] for r in link["refs"]}) > 1 for link in links.values())
        assert not any(r["type"] == "edge" for link in links.values() for r in link["refs"])

    def test_minimal_links_labels_and_ids_only(self):
        links = {link["key"] for link in Engagement(LOG4SHELL).build(details="minimal")["links"]}
        assert "attack:T1190" in links  # in labels and ids
        assert "cve:CVE-2021-44228" not in links  # only in fields, which minimal drops


def _manifest(tmp_path, text):
    shutil.copy(TEMPLATES / "attack-graphs" / "simple_network.tml", tmp_path / "net.tml")
    (tmp_path / "engagement.toml").write_text(text, encoding="utf-8")
    return Engagement(tmp_path / "engagement.toml")


class TestValidation:
    @pytest.mark.parametrize(
        "pictures,message",
        [
            ("", "lists no pictures"),
            ('[[pictures]]\nmodule = "attack_graph"\nconfig = "net.tml"', "needs an id"),
            ('[[pictures]]\nid = "a b"\nmodule = "attack_graph"\nconfig = "net.tml"', "needs an id"),
            ('[[pictures]]\nid = "a"\nmodule = "binary"\nconfig = "net.tml"', "unknown module 'binary'"),
            ('[[pictures]]\nid = "a"\nmodule = "attack_graph"', "has no config"),
            ('[[pictures]]\nid = "a"\nmodule = "attack_graph"\nconfig = "/etc/passwd"', "must be a path relative"),
            ('[[pictures]]\nid = "a"\nmodule = "attack_graph"\nconfig = "../net.tml"', "outside the manifest's folder"),
            ('[[pictures]]\nid = "a"\nmodule = "attack_graph"\nconfig = "missing.tml"', "not found"),
            (
                '[[pictures]]\nid = "a"\nmodule = "attack_graph"\nconfig = "net.tml"\noptions = { colour = "red" }',
                "unknown option(s) colour",
            ),
            # An option of another module: attack graphs have no mode (was a TypeError in build)
            (
                '[[pictures]]\nid = "a"\nmodule = "attack_graph"\nconfig = "net.tml"\noptions = { mode = "tree" }',
                "option(s) mode that module 'attack_graph' does not take",
            ),
        ],
    )
    def test_structure(self, tmp_path, pictures, message):
        engagement = _manifest(tmp_path, f'[engagement]\nname = "E"\n{pictures}\n')
        errors = engagement.validate()
        assert any(message in e for e in errors), errors
        with pytest.raises(ValueError, match=re.escape(message)):
            engagement.build()

    def test_duplicate_ids(self, tmp_path):
        picture = '[[pictures]]\nid = "a"\nmodule = "attack_graph"\nconfig = "net.tml"\n'
        assert any("listed twice" in e for e in _manifest(tmp_path, picture * 2).validate())

    def test_picture_problems_are_named(self, tmp_path):
        (tmp_path / "broken.tml").write_text('[graph]\nname = "x"\n', encoding="utf-8")
        engagement = _manifest(tmp_path, '[[pictures]]\nid = "bad"\nmodule = "attack_graph"\nconfig = "broken.tml"\n')
        errors = engagement.validate()
        assert errors and all(e.startswith("Picture 'bad': ") for e in errors)

    def test_pictures_keyed_by_id_and_manifest_data(self, tmp_path):
        engagement = _manifest(tmp_path, '[pictures.net]\nmodule = "attack_graph"\nconfig = "net.tml"\n')
        assert engagement.validate() == []
        assert engagement.name == "Engagement"
        data = Engagement({"pictures": [{"id": "n", "module": "attack_graph", "config": "net.tml"}]}, base_dir=tmp_path)
        assert [p["id"] for p in data.build(details="minimal")["pictures"]] == ["n"]
        with pytest.raises(ValueError, match="base_dir"):
            Engagement({"pictures": []})
        with pytest.raises(ValueError, match="Invalid details"):
            data.build(details="all")


def test_atlas_ids_are_not_also_attack_ids():
    model = {"nodes": {"x": {"label": "Prompt injection AML.T0051"}}, "edges": []}
    links = shared_references([{"id": "a", "model": model}, {"id": "b", "model": model}])
    assert [link["key"] for link in links] == ["atlas:AML.T0051", "label:prompt injection aml.t0051"]


class TestLabelLinks:
    """Same-name links: on by default, off or per name from the manifest."""

    MODEL = {"nodes": {"w": {"label": "Web Server CVE-2021-44228"}, "i": {"label": "Internet"}}, "edges": []}

    def _links(self, **kwargs):
        pictures = [{"id": "a", "model": self.MODEL}, {"id": "b", "model": self.MODEL}]
        return [link["key"] for link in shared_references(pictures, **kwargs)]

    def test_names_link_by_default(self):
        assert self._links() == ["cve:CVE-2021-44228", "label:internet", "label:web server cve-2021-44228"]

    def test_ignored_names_any_case_and_spacing(self):
        assert self._links(ignore_labels=["  INTERNET "]) == ["cve:CVE-2021-44228", "label:web server cve-2021-44228"]

    def test_identifiers_only(self):
        assert self._links(link_labels=False) == ["cve:CVE-2021-44228"]

    def test_from_the_manifest(self, tmp_path):
        manifest = utils.ReadConfigFile(str(LOG4SHELL))
        everything = {
            link["key"] for link in Engagement(manifest, base_dir=LOG4SHELL.parent).build(details="minimal")["links"]
        }
        assert "label:payments-svc" in everything
        manifest["engagement"]["ignore_labels"] = ["Payments-SVC"]
        ignored = {
            link["key"] for link in Engagement(manifest, base_dir=LOG4SHELL.parent).build(details="minimal")["links"]
        }
        assert ignored == everything - {"label:payments-svc"}
        manifest["engagement"]["link_labels"] = False
        ids_only = Engagement(manifest, base_dir=LOG4SHELL.parent).build(details="minimal")["links"]
        assert ids_only and all(link["kind"] != "label" for link in ids_only)

    @pytest.mark.parametrize(
        "meta,message",
        [
            ({"link_labels": "no"}, "link_labels must be true or false"),
            ({"ignore_labels": "Internet"}, "ignore_labels must be a list"),
        ],
    )
    def test_invalid_settings(self, meta, message):
        manifest = utils.ReadConfigFile(str(LOG4SHELL))
        manifest["engagement"].update(meta)
        engagement = Engagement(manifest, base_dir=LOG4SHELL.parent)
        assert any(message in e for e in engagement.validate())
        with pytest.raises(ValueError, match=message):
            engagement.build()


class TestPage:
    """One offline page for an engagement [IV7.11 follow-up]."""

    def test_two_templates_per_picture_and_a_tab_each(self):
        page = Engagement(LOG4SHELL).build_html()
        assert page.count('<template id="usv-picture-') == 6  # each picture light and dark
        assert page.count('-other">') == 3
        assert page.count('role="tab"') == 3
        assert '<div id="stage"></div>' in page  # pictures are mounted one at a time
        csp = re.search(r'Content-Security-Policy" content="([^"]+)"', page).group(1)
        script = re.search(r'<script type="module">(.*)</script>', page, re.S).group(1)
        assert html_export.script_hash(script) in csp

    def test_text_is_escaped(self, tmp_path):
        shutil.copy(TEMPLATES / "attack-graphs" / "simple_network.tml", tmp_path / "net.tml")
        evil = "</script><img src=x onerror=alert(1)>"
        manifest = {
            "engagement": {"name": evil},
            "pictures": [{"id": "n", "module": "attack_graph", "config": "net.tml", "title": evil}],
        }
        page = Engagement(manifest, base_dir=tmp_path).build_html(details="minimal")
        assert "<img src=x" not in page
        data = json.loads(re.search(r'id="usv-engagement">(.*?)</script>', page, re.S).group(1))
        assert data["pictures"][0]["title"] == evil and data["name"] == evil


def test_cli_writes_the_page(tmp_path):
    from usecvislib import usecvis

    assert usecvis.main(["-i", str(LOG4SHELL), "-o", str(tmp_path / "eng"), "--engagement"]) == 0
    assert (tmp_path / "eng.html").read_text(encoding="utf-8").count("<template id=") == 6
