#!/usr/bin/env python3
"""Regression tests for fail-closed reports and stable approval identity."""
import copy
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("internal_read_policy", Path(__file__).with_name("policy.py"))
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)
PolicyError, canonical, check_diff, manifest, targets = (
    policy.PolicyError, policy.canonical, policy.check_diff, policy.manifest, policy.targets)


class Contract(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.metadata = {
            "id": "IR-TEST", "item": "probe::acquire", "disposition": "out-of-family",
            "category": "fixture", "reason": "Read the regression fixture",
            "creation": {"policy": "none", "basis": "Existing fixture input"},
        }
        self.operation = {
            "schema": 1, "kind": "operation", "owner": "probe::acquire",
            "reason": "internal-read:v1 " + json.dumps(self.metadata),
            "lint": "clippy::disallowed_methods", "resolved": "std::fs::read",
            "configured_path": "probe::alias", "rule_reason": "inventory-op:fs::read",
            "leaf_digest": policy.digest(b"let _ = std::fs::read(input);"),
            "source_leaf_observed": True,
            "source_leaf_span": {"file": "src/a.rs", "lo": 5, "hi": 25},
            "span": {"file": "src/a.rs", "lo": 10, "hi": 20},
        }
        rule = policy.tomllib.loads((policy.ROOT / "clippy.toml").read_text())["disallowed-methods"][0]
        self.journal = dict(self.operation, reason="A reviewed journal call",
                            configured_path=rule["path"], resolved=rule["path"],
                            rule_reason=rule["reason"])
        self.exemption = {"journal_exemption": True, "item": self.journal["owner"],
                          **{key: self.journal[key] for key in
                             ("reason", "lint", "resolved", "configured_path", "rule_reason")}}
        self.complete = {
            "schema": 1, "kind": "complete", "success": True, "syntax_complete": True,
            "expanded_complete": True, "hir_complete": True,
        }

    def report(self, rows, filename="report.jsonl"):
        path = self.root / filename
        rows = [{"schema": 1, "kind": "syntax_loaded", "scope": "crate"},
                {"schema": 1, "kind": "expansion_complete", "records": 0, "matched": 0},
                {"schema": 1, "kind": "hir_complete"}, *rows]
        path.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return path

    def generate(self, row=None):
        return manifest([("all-features", self.report([row or self.operation, self.complete]))], {})

    def test_regression_rebinding_configured_reexport_diffs_actual_definition(self):
        first = self.generate()
        rebound = dict(self.operation, resolved="another::open")
        second = self.generate(rebound)
        self.assertEqual(first["entries"][0]["reason"], second["entries"][0]["reason"])
        self.assertNotEqual(first, second)
        approved = self.root / "manifest.json"
        approved.write_text(canonical(first))
        with self.assertRaisesRegex(PolicyError, "manifest changed"):
            check_diff(second, approved)

    def test_regression_line_shift_and_scratch_path_do_not_change_manifest(self):
        first = self.generate()
        shifted = dict(self.operation, span={"file": "src/b.rs", "lo": 100, "hi": 110},
                       source_leaf_span={"file": "src/b.rs", "lo": 95, "hi": 115})
        self.assertEqual(first, self.generate(shifted))

    def test_regression_second_operation_cannot_share_one_approval(self):
        path = self.report([self.operation, self.operation, self.complete])
        with self.assertRaisesRegex(PolicyError, "multiple operations"):
            manifest([("default", path)], {})

    def test_regression_missing_actual_lookup_cannot_use_stock_diagnostics(self):
        for missing in ("resolved", "configured_path", "rule_reason"):
            row = self.operation.copy()
            del row[missing]
            with self.assertRaises(PolicyError):
                self.generate(row)

    def test_regression_generated_or_outside_primary_cannot_approve_itself(self):
        for row in (dict(self.operation, source_leaf_observed=False),
                    dict(self.operation, span={"file": "/out/generated.rs", "lo": 10, "hi": 20}),
                    dict(self.operation, span={"file": "out/generated.rs", "lo": 10, "hi": 20}),
                    dict(self.operation, span={"file": "src/a.rs", "lo": 1, "hi": 50})):
            with self.assertRaisesRegex(PolicyError, "(unowned|not contained)"):
                self.generate(row)

    def test_regression_source_allow_does_not_approve_unmarked_lookup(self):
        row = self.operation.copy()
        del row["reason"]
        with self.assertRaisesRegex(PolicyError, "literal"):
            self.generate(row)

    def test_regression_journal_reason_cannot_approve_inventory_operation(self):
        row = dict(self.operation, reason="Journal authorization")
        with self.assertRaisesRegex(PolicyError, "literal"):
            self.generate(row)

    def test_regression_journal_needs_explicit_flag_and_exact_lookup(self):
        path = self.report([self.journal, self.complete])
        with self.assertRaisesRegex(PolicyError, "explicit journal exemption"):
            manifest([("default", path)], {})
        for flag in (False, None):
            approval = dict(self.exemption, journal_exemption=flag)
            with self.assertRaisesRegex(PolicyError, "explicit manifest flag"):
                manifest([("default", path)], {}, [approval])
        approved = manifest([("default", path)], {}, [self.exemption])
        entry = approved["entries"][0]
        self.assertTrue(entry["journal_exemption"])
        self.assertEqual(entry["multiplicity"], 1)
        for field in ("resolved", "configured_path", "rule_reason", "lint"):
            row = dict(self.journal, **{field: "changed"})
            path = self.report([row, self.complete])
            with self.assertRaisesRegex(PolicyError, "(lookup differs|lint differs)"):
                manifest([("default", path)], {}, [self.exemption])

    def test_regression_journal_flag_cannot_approve_inventory_or_unknown_rules(self):
        row = dict(self.operation, reason=self.journal["reason"])
        path = self.report([row, self.complete])
        with self.assertRaisesRegex(PolicyError, "cannot approve an inventory rule"):
            manifest([("default", path)], {}, [self.exemption])
        for changed in (dict(rule_reason="unknown-policy"),
                        dict(configured_path="std::fs::read"),
                        dict(rule_reason="inventory-op:fs::read")):
            approval = dict(self.exemption, **changed)
            with self.assertRaisesRegex(PolicyError, "independent root Clippy rule"):
                manifest([("default", path)], {}, [approval])

    def test_regression_inactive_noninventory_reason_requires_manifest(self):
        row = {"schema": 1, "kind": "expectation", "native_active": False, "owner": self.journal["owner"],
               "lint": "clippy::disallowed_methods", "reason": self.journal["reason"],
               "leaf": {"tokens": "let _ = journal();"}}
        path = self.report([row, self.complete])
        with self.assertRaisesRegex(PolicyError, "literal internal-read:v1 reason"):
            manifest([("default", path)], {})
        entry = manifest([("default", path)], {}, [self.exemption])["entries"][0]
        self.assertTrue(entry["journal_exemption"])
        self.assertFalse(entry["native_observed"])
        ambiguous = dict(self.exemption, item="probe::other")
        with self.assertRaisesRegex(PolicyError, "duplicate expectation reason on different items"):
            manifest([("default", path)], {}, [self.exemption, ambiguous])

    def test_regression_active_shadowed_source_expectation_cannot_disappear(self):
        row = {"schema": 1, "kind": "expectation", "source": True, "owner": self.operation["owner"],
               "lint": "clippy::disallowed_methods", "reason": "unreviewed shadowed approval",
               "leaf": {"tokens": "let _ = std::fs::read(input);"}}
        path = self.report([row, self.complete])
        with self.assertRaisesRegex(PolicyError, "literal internal-read:v1 reason"):
            manifest([("default", path)], {})
        row = dict(row, reason=self.operation["reason"])
        path = self.report([row, self.operation, self.complete])
        entry = manifest([("default", path)], {})["entries"][0]
        self.assertTrue(entry["native_observed"])
        self.assertEqual(entry["multiplicity"], 1)
        path = self.report([row, row, self.complete])
        with self.assertRaisesRegex(PolicyError, "multiple operations/marks"):
            manifest([("default", path)], {})

    def test_regression_copied_journal_reason_keeps_inactive_item_owner(self):
        """Regression: an inactive journal-reason copy merged into the approved item."""
        copied = {"schema": 1, "kind": "expectation", "source": True,
                  "owner": "probe::hidden", "lint": self.journal["lint"],
                  "reason": self.journal["reason"],
                  "leaf": {"tokens": "let _ = std::fs::read(input);"}}
        owned = self.report([self.journal, self.complete], "owned.jsonl")
        hidden = self.report([copied, self.complete], "hidden.jsonl")
        for reports in ([("default", hidden)],
                        [("default", owned), ("all-features", hidden)],
                        [("default", hidden), ("all-features", owned)]):
            with self.assertRaisesRegex(PolicyError, "duplicate expectation reason on different items"):
                manifest(reports, {}, [self.exemption])
        for rows in ([self.journal, copied], [copied, self.journal]):
            with self.assertRaisesRegex(PolicyError, "duplicate expectation reason on different items"):
                manifest([("default", self.report([*rows, self.complete]))], {}, [self.exemption])

    def test_regression_source_native_merge_collisions_fail_in_both_orders(self):
        """Regression: native observations overwrote conflicting source leaves."""
        source = {"schema": 1, "kind": "expectation", "source": True,
                  "owner": self.operation["owner"], "lint": self.operation["lint"],
                  "reason": self.operation["reason"], "leaf": {"tokens": "different source leaf"}}
        for operation, exemptions in ((self.operation, []), (self.journal, [self.exemption])):
            source["reason"] = operation["reason"]
            op = self.report([operation, self.complete], "native.jsonl")
            mark = self.report([source, self.complete], "source.jsonl")
            for reports in ([("default", op), ("all-features", mark)],
                            [("default", mark), ("all-features", op)]):
                with self.assertRaisesRegex(PolicyError, "conflicting compiler observations"):
                    manifest(reports, {}, exemptions)
            for rows in ([operation, source], [source, operation]):
                with self.assertRaisesRegex(PolicyError, "conflicting compiler observations"):
                    manifest([("default", self.report([*rows, self.complete]))], {}, exemptions)

    def test_regression_source_native_lint_collisions_fail_in_both_orders(self):
        """Regression: source/native merges lost the source protected-lint identity."""
        source = {"schema": 1, "kind": "expectation", "source": True,
                  "owner": self.operation["owner"], "lint": "clippy::disallowed_types",
                  "reason": self.operation["reason"],
                  "leaf": {"tokens": "let _ = std::fs::read(input);"}}
        native = self.report([self.operation, self.complete], "native.jsonl")
        mark = self.report([source, self.complete], "source.jsonl")
        for reports in ([("default", native), ("all-features", mark)],
                        [("default", mark), ("all-features", native)]):
            with self.assertRaisesRegex(PolicyError, "conflicting compiler observations"):
                manifest(reports, {})
        for rows in ([self.operation, source], [source, self.operation]):
            with self.assertRaisesRegex(PolicyError, "conflicting compiler observations"):
                manifest([("default", self.report([*rows, self.complete]))], {})

    def test_regression_source_owner_cannot_come_from_reason_metadata(self):
        source = {"schema": 1, "kind": "expectation", "source": True,
                  "owner": "probe::hidden", "lint": self.operation["lint"],
                  "reason": self.operation["reason"], "leaf": {"tokens": "unused"}}
        with self.assertRaisesRegex(PolicyError, "declared owner differs"):
            manifest([("default", self.report([source, self.complete]))], {})
        del source["owner"]
        with self.assertRaisesRegex(PolicyError, "no compiler item owner"):
            manifest([("default", self.report([source, self.complete]))], {})

    def test_regression_unresolved_source_impl_owner_fails_closed(self):
        source = {"schema": 1, "kind": "expectation", "source": True,
                  "owner": "probe::<unresolved-impl>::acquire", "lint": self.operation["lint"],
                  "reason": self.operation["reason"], "leaf": {"tokens": "let _ = std::fs::read(input);"},
                  "owner_span": {"file": "src/a.rs", "lo": 1, "hi": 30}}
        with self.assertRaisesRegex(PolicyError, "requires a resolved compiler impl owner"):
            manifest([("default", self.report([source, self.complete]))], {})
        binding = {"schema": 1, "kind": "source_owner", "owner": self.operation["owner"],
                   "span": source["owner_span"]}
        candidate = manifest([("default", self.report([source, binding, self.operation, self.complete]))], {})
        self.assertEqual(candidate["entries"][0]["item"], self.operation["owner"])

    def test_regression_stale_and_broad_journal_expectations_fail(self):
        row = dict(self.journal, kind="expectation", active=True)
        path = self.report([row, self.complete])
        with self.assertRaisesRegex(PolicyError, "no inventory lookup"):
            manifest([("default", path)], {}, [self.exemption])
        row = dict(self.journal, broad=True)
        path = self.report([row, self.complete])
        with self.assertRaisesRegex(PolicyError, "broad inventory expectation"):
            manifest([("default", path)], {}, [self.exemption])

    def test_regression_compiler_owner_must_match_literal_owner(self):
        with self.assertRaisesRegex(PolicyError, "declared owner"):
            self.generate(dict(self.operation, owner="probe::different"))

    def test_regression_broad_owner_and_unknown_namespace_fail(self):
        with self.assertRaisesRegex(PolicyError, "broad"):
            self.generate(dict(self.operation, broad=True))
        with self.assertRaisesRegex(PolicyError, "namespace"):
            self.generate(dict(self.operation, rule_reason="unknown-policy"))

    def test_regression_stale_active_metadata_without_event_fails(self):
        row = dict(self.operation, kind="expectation", active=True)
        with self.assertRaisesRegex(PolicyError, "no inventory lookup"):
            self.generate(row)

    def test_regression_malformed_partial_and_missing_reports_fail(self):
        path = self.root / "bad.jsonl"
        for contents in ("", "{}", "{broken}\n", json.dumps(self.operation) + "\n"):
            path.write_text(contents)
            with self.assertRaises(PolicyError):
                manifest([("default", path)], {})

    def test_regression_duplicate_ids_and_conflicting_profile_events_fail(self):
        other = copy.deepcopy(self.operation)
        review = dict(self.metadata, reason="Different reviewed purpose")
        other["reason"] = "internal-read:v1 " + json.dumps(review)
        path = self.report([self.operation, other, self.complete])
        with self.assertRaisesRegex(PolicyError, "duplicate expectation id"):
            manifest([("default", path)], {})
        first = self.report([self.operation, self.complete], "one.jsonl")
        other = dict(self.operation, resolved="rebound::open")
        second = self.report([other, self.complete], "two.jsonl")
        with self.assertRaisesRegex(PolicyError, "conflicting compiler"):
            manifest([("default", first), ("all-features", second)], {})

    def test_regression_custom_bin_and_proc_macro_are_production(self):
        metadata = {"workspace_members": ["p"], "packages": [{
            "id": "p", "name": "custom", "targets": [
                {"name": "driver", "src_path": "/tmp/custom.rs", "kind": ["bin"], "crate_types": ["bin"]},
                {"name": "derive", "src_path": "/tmp/derive.rs", "kind": ["proc-macro"], "crate_types": ["proc-macro"]},
                {"name": "builder", "src_path": "/tmp/build.rs", "kind": ["custom-build"], "crate_types": ["bin"]},
                {"name": "example", "src_path": "/tmp/example.rs", "kind": ["example"], "crate_types": ["bin"]},
            ]}]}
        rows = targets(metadata, ["--workspace", "--lib", "--bins"])
        self.assertEqual({r["crate"] for r in rows}, {"derive", "driver"})

    def test_regression_328_boot_id_target_review_and_manifest_configuration(self):
        """Regression: the Linux boot-ID reader needs an N4 source review too."""
        here = Path(__file__).parent
        config = json.loads((here / "policy.json").read_text())
        reviews = [r for r in config["reviewed_target_files"]
                   if r["file"] == "ratarmount-compositing/src/relaxed_durability.rs"]
        self.assertEqual(len(reviews), 1)
        for field in ("reviewer", "provenance", "reason"):
            self.assertTrue(reviews[0][field])
        approved = json.loads((here / "manifest.json").read_text())
        files = ["clippy.toml", "profiles.json", "policy.json", "diagnostics.py",
                 "policy.py", "dispatch.py"]
        self.assertEqual(approved["policy"]["configuration"],
                         policy.digest(b"".join((here / f).read_bytes() for f in files)))

    def test_regression_326_parent_creation_review_matches_source(self):
        """Regression: parent creation's approval still claimed default/umask modes.

        This checks the reviewed source/reason/leaf change without the pinned
        compiler driver; production identity/fulfillment still requires CI.
        """
        source = (policy.ROOT / "ratarmount-compositing/src/write_overlay.rs").read_text()
        found = re.findall(
            r'(internal-read:v1 \{"id":"IR-E0008-M01"[^\n]+?)"###\s*\)\]\s*'
            r'(let created = fs::create_dir\(&real\);)', source)
        self.assertEqual(len(found), 1)
        reason, _ = found[0]
        approved = json.loads((Path(__file__).parent / "manifest.json").read_text())
        entries = [e for e in approved["entries"]
                   if e.get("metadata", {}).get("id") == "IR-E0008-M01"]
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["reason"], reason)
        metadata = policy.metadata_reason(reason)
        self.assertEqual(entry["metadata"], metadata)
        self.assertEqual(entry["item"], metadata["item"])
        self.assertEqual(metadata["creation"]["policy"], "exclusive-directory")
        self.assertIn("visible mode preserved in overlay metadata", metadata["creation"]["basis"])
        self.assertEqual(entry["configured_path"], "std::fs::create_dir")
        self.assertEqual(entry["resolved"], "std::fs::create_dir")
        self.assertEqual(entry["rule_reason"], "inventory-op:fs::create_dir")
        # proc_macro2::TokenStream::to_string(), the driver's normalized leaf.
        self.assertEqual(entry["leaf_digest"],
                         policy.digest(b"let created = fs :: create_dir (& real) ;"))

    def test_regression_316_mkdir_creation_reviews_match_source(self):
        """Regression: exclusive leaf creation and recursive parents need separate approvals."""
        source = (policy.ROOT / "ratarmount-compositing/src/write_overlay.rs").read_text()
        approved = json.loads((Path(__file__).parent / "manifest.json").read_text())
        for identity, function, argument, creation in (
            ("IR-E0014-M01", "create_dir", "&real", "exclusive-directory"),
            ("IR-316-MKDIR-PARENTS", "create_dir_all", "parent", "recursive-directory"),
        ):
            with self.subTest(identity=identity):
                statement = f"fs::{function}({argument})?;"
                found = re.findall(
                    r'(internal-read:v1 \{"id":"' + identity + r'"[^\n]+?)"###\s*\)\]\s*'
                    + re.escape(statement), source)
                self.assertEqual(len(found), 1)
                entries = [e for e in approved["entries"]
                           if e.get("metadata", {}).get("id") == identity]
                self.assertEqual(len(entries), 1)
                entry = entries[0]
                metadata = policy.metadata_reason(found[0])
                self.assertEqual(entry["reason"], found[0])
                self.assertEqual(entry["metadata"], metadata)
                self.assertEqual(entry["item"], metadata["item"])
                self.assertEqual(metadata["creation"]["policy"], creation)
                self.assertEqual(entry["configured_path"], "std::fs::" + function)
                self.assertEqual(entry["resolved"], "std::fs::" + function)
                self.assertEqual(entry["rule_reason"], "inventory-op:fs::" + function)
                tokens = f"fs :: {function} ({argument.replace('&', '& ')}) ?;"
                self.assertEqual(entry["leaf_digest"], policy.digest(tokens.encode()))

    def test_regression_182_socket_reviews_match_source(self):
        """Regression: moved socket expectations need exact, non-orphaned approvals.

        This is a narrow source/manifest consistency check, not a substitute for
        the pinned driver's compiler identity and fulfillment checks.
        """
        source = (policy.ROOT / "ratarmount-core/src/owner_socket.rs").read_text()
        approved = json.loads((Path(__file__).parent / "manifest.json").read_text())
        prefix = "ratarmount_core::owner_socket::"
        expected = {
            "IR-E0034-T01": "stage_dir", "IR-E0034-M01": "stage_dir",
            "IR-E0035-M01": "stage_dir", "IR-B0289-T01": "bind_staged",
            "IR-B0289-M01": "bind_staged", "IR-B0289-M02": "bind_staged",
            "IR-E0036-M01": "rename_noreplace",
        }
        reasons = re.findall(r'r###"(internal-read:v1 .*?)"###', source)
        self.assertEqual(len(reasons), len(expected))
        self.assertEqual({policy.metadata_reason(r)["id"] for r in reasons}, set(expected))
        entries = [e for e in approved["entries"] if e["item"].startswith(prefix)]
        self.assertEqual(len(entries), len(expected))
        for reason in reasons:
            metadata = policy.metadata_reason(reason)
            with self.subTest(identity=metadata["id"]):
                matches = [e for e in approved["entries"]
                           if e.get("metadata", {}).get("id") == metadata["id"]]
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0]["reason"], reason)
                self.assertEqual(matches[0]["metadata"], metadata)
                self.assertEqual(matches[0]["item"], prefix + expected[metadata["id"]])
        # No approvals for the removed duplicate helpers in either daemon.
        removed = {f"{crate}::linux::{function}"
                   for crate in ("ratarmount_csi", "ratarmount_volume_plugin")
                   for function in ("stage_dir", "bind_staged", "rename_noreplace")}
        self.assertFalse(removed & {e["item"] for e in approved["entries"]})
        for filename in ("ratarmount-csi/src/linux.rs", "ratarmount-volume-plugin/src/main.rs"):
            daemon = (policy.ROOT / filename).read_text()
            for reason in re.findall(r'r###"(internal-read:v1 .*?)"###', daemon):
                metadata = policy.metadata_reason(reason)
                matches = [e for e in approved["entries"]
                           if e.get("metadata", {}).get("id") == metadata["id"]]
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0]["reason"], reason)
                self.assertEqual(matches[0]["metadata"], metadata)
                self.assertEqual(matches[0]["item"], metadata["item"])
        # Reviewed renameat2 leaf now uses the held dirfd and constant `s`.
        tokens = ('let rc = unsafe { libc :: syscall (libc :: SYS_renameat2 , '
                  'from_dir_fd , c"s" . as_ptr () , libc :: AT_FDCWD , '
                  'to . as_ptr () , libc :: RENAME_NOREPLACE ,) } ;')
        rename = next(e for e in entries if e["metadata"]["id"] == "IR-E0036-M01")
        leaf = re.search(r'let rc = unsafe \{.*?\n    \};', source, re.S).group()
        self.assertEqual(re.sub(r"\s+", "", leaf), re.sub(r"\s+", "", tokens))
        self.assertEqual(rename["leaf_digest"], policy.digest(tokens.encode()))
        self.assertEqual(rename["configured_path"], "libc::syscall")
        self.assertEqual(rename["resolved"], "libc::unix::linux_like::linux::syscall")


class CargoLockAndJobs(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_default_unset_preserves_jobs_and_global_lock(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"CARGO_BUILD_JOBS": "16"}, clear=True), \
             mock.patch.object(policy.sys, "stdout", stdout), \
             mock.patch.object(policy.sys, "stderr", stderr), \
             mock.patch.object(policy.subprocess, "run") as run_mock:
            policy.cargo(["metadata", "--no-deps"])
        run_mock.assert_called_once()
        command = run_mock.call_args.args[0]
        kwargs = run_mock.call_args.kwargs
        self.assertEqual(command, ["flock", "/tmp/muse-cargo.lock", "cargo", "metadata", "--no-deps"])
        self.assertEqual(kwargs["env"]["CARGO_BUILD_JOBS"], "2")
        self.assertTrue(kwargs["check"])
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")

    def test_empty_env_vars_fall_back_to_defaults(self):
        env = {"RATARMOUNT_POLICY_JOBS": "", "RATARMOUNT_CARGO_LOCK": ""}
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(policy.sys, "stdout", stdout), \
             mock.patch.object(policy.sys, "stderr", stderr), \
             mock.patch.object(policy.subprocess, "run") as run_mock:
            policy.cargo(["--version"], env=env)
        command = run_mock.call_args.args[0]
        kwargs = run_mock.call_args.kwargs
        self.assertEqual(command, ["flock", "/tmp/muse-cargo.lock", "cargo", "--version"])
        self.assertEqual(kwargs["env"]["CARGO_BUILD_JOBS"], "2")
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")

    def test_policy_jobs_override_and_invalid_values(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(policy.sys, "stdout", stdout), \
             mock.patch.object(policy.sys, "stderr", stderr), \
             mock.patch.object(policy.subprocess, "run") as run_mock:
            policy.cargo(["--version"], env={"RATARMOUNT_POLICY_JOBS": "4"})
        self.assertEqual(run_mock.call_args.kwargs["env"]["CARGO_BUILD_JOBS"], "4")
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue().splitlines(),
            ["policy.py: non-default override active (jobs=4, cargo_lock=/tmp/muse-cargo.lock)"],
        )
        for invalid in ("0", "-1", "abc", "+4", "4.5", " 4 ", " ", "\u0663"):
            with self.subTest(value=invalid):
                stderr = io.StringIO()
                with mock.patch.object(policy.sys, "stderr", stderr), \
                     mock.patch.object(policy.subprocess, "run") as run_mock:
                    with self.assertRaisesRegex(ValueError, "RATARMOUNT_POLICY_JOBS"):
                        policy.cargo(["--version"], env={"RATARMOUNT_POLICY_JOBS": invalid})
                    run_mock.assert_not_called()
                self.assertEqual(stderr.getvalue(), "")

    def test_cargo_lock_worktree_creates_parent_dirs_and_locks_per_worktree(self):
        expected_lock = self.root / "target" / "internal-read-clippy" / "cargo.lock"
        self.assertFalse(expected_lock.parent.exists())
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(policy, "ROOT", self.root), \
             mock.patch.object(policy.sys, "stdout", stdout), \
             mock.patch.object(policy.sys, "stderr", stderr), \
             mock.patch.object(policy.subprocess, "run") as run_mock:
            policy.cargo(["clippy", "--lib"], env={"RATARMOUNT_CARGO_LOCK": "worktree"})
        self.assertTrue(expected_lock.parent.is_dir())
        command = run_mock.call_args.args[0]
        self.assertEqual(command, ["flock", str(expected_lock), "cargo", "clippy", "--lib"])
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue().splitlines(),
            [f"policy.py: non-default override active (jobs=2, cargo_lock=worktree ({expected_lock}))"],
        )

    def test_cargo_lock_none_runs_cargo_without_flock(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(policy.sys, "stdout", stdout), \
             mock.patch.object(policy.sys, "stderr", stderr), \
             mock.patch.object(policy.subprocess, "run") as run_mock:
            policy.cargo(["clippy", "--lib"], env={"RATARMOUNT_CARGO_LOCK": "none"})
        command = run_mock.call_args.args[0]
        self.assertEqual(command, ["cargo", "clippy", "--lib"])
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue().splitlines(),
            ["policy.py: non-default override active (jobs=2, cargo_lock=none)"],
        )

    def test_cargo_lock_custom_absolute_path(self):
        custom = "/tmp/custom.lock"
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(policy.sys, "stdout", stdout), \
             mock.patch.object(policy.sys, "stderr", stderr), \
             mock.patch.object(policy.subprocess, "run") as run_mock:
            policy.cargo(["metadata"], env={"RATARMOUNT_CARGO_LOCK": custom})
        command = run_mock.call_args.args[0]
        self.assertEqual(command, ["flock", custom, "cargo", "metadata"])
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            stderr.getvalue().splitlines(),
            [f"policy.py: non-default override active (jobs=2, cargo_lock={custom})"],
        )

    def test_cargo_lock_rejects_relative_and_invalid_paths(self):
        for invalid in (
            "custom.lock",
            "./custom.lock",
            "../custom.lock",
            "target/cargo.lock",
            "WORKTREE",
            "None",
            " ",
            "/",
            "/tmp/",
            "/tmp/.",
            "/tmp/../custom.lock",
            "/tmp/bad\x00.lock",
            str(self.root),
        ):
            with self.subTest(value=invalid):
                stderr = io.StringIO()
                with mock.patch.object(policy.sys, "stderr", stderr), \
                     mock.patch.object(policy.subprocess, "run") as run_mock:
                    with self.assertRaisesRegex(ValueError, "RATARMOUNT_CARGO_LOCK"):
                        policy.cargo(["--version"], env={"RATARMOUNT_CARGO_LOCK": invalid})
                    run_mock.assert_not_called()
                self.assertEqual(stderr.getvalue(), "")

    def test_regression_override_emits_single_stderr_notice_per_run(self):
        """Regression: non-default overrides must be visibly logged once on stderr."""
        sentinel = RuntimeError("stop after metadata")
        metadata_result = mock.Mock(stdout='{"packages":[],"workspace_members":[]}')
        expected_worktree = self.root / "target" / "internal-read-clippy" / "cargo.lock"
        cases = [
            ({}, []),
            (
                {"RATARMOUNT_POLICY_JOBS": "4"},
                ["policy.py: non-default override active (jobs=4, cargo_lock=/tmp/muse-cargo.lock)"],
            ),
            (
                {"RATARMOUNT_CARGO_LOCK": "worktree"},
                [f"policy.py: non-default override active (jobs=2, cargo_lock=worktree ({expected_worktree}))"],
            ),
            (
                {"RATARMOUNT_POLICY_JOBS": "8", "RATARMOUNT_CARGO_LOCK": "none"},
                ["policy.py: non-default override active (jobs=8, cargo_lock=none)"],
            ),
            (
                {"RATARMOUNT_POLICY_JOBS": "3", "RATARMOUNT_CARGO_LOCK": "/tmp/custom.lock"},
                ["policy.py: non-default override active (jobs=3, cargo_lock=/tmp/custom.lock)"],
            ),
        ]
        for env_update, expected_lines in cases:
            with self.subTest(env=env_update):
                stdout, stderr = io.StringIO(), io.StringIO()
                with mock.patch.dict(os.environ, env_update, clear=True), \
                     mock.patch.object(policy, "ROOT", self.root), \
                     mock.patch.object(policy.sys, "stdout", stdout), \
                     mock.patch.object(policy.sys, "stderr", stderr), \
                     mock.patch.object(policy.subprocess, "run", return_value=metadata_result) as run_mock, \
                     mock.patch.object(policy, "validate_config", side_effect=sentinel):
                    with self.assertRaises(RuntimeError) as caught:
                        policy.run(mock.Mock())
                self.assertIs(caught.exception, sentinel)
                run_mock.assert_called_once()
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(stderr.getvalue().splitlines(), expected_lines)

    def test_regression_ci_workflows_do_not_set_policy_overrides(self):
        """Regression: CI workflows must always run under the default lock and job limits."""
        workflows_dir = policy.ROOT / ".github" / "workflows"
        workflows = sorted(
            [*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")]
        )
        self.assertIn(workflows_dir / "ci.yml", workflows)
        for workflow in workflows:
            text = workflow.read_text()
            for variable in ("RATARMOUNT_POLICY_JOBS", "RATARMOUNT_CARGO_LOCK"):
                self.assertNotIn(variable, text, f"{workflow.name} must not reference {variable}")

    def test_main_fails_closed_on_invalid_env_overrides(self):
        for env_update, expected_text in (
            ({"RATARMOUNT_POLICY_JOBS": "0"}, "RATARMOUNT_POLICY_JOBS"),
            ({"RATARMOUNT_CARGO_LOCK": "relative.lock"}, "RATARMOUNT_CARGO_LOCK"),
        ):
            with self.subTest(env=env_update):
                stderr = io.StringIO()
                with mock.patch.dict(os.environ, env_update, clear=True), \
                     mock.patch.object(policy.sys, "argv", ["policy.py"]), \
                     mock.patch.object(policy.sys, "stderr", stderr), \
                     mock.patch.object(policy.subprocess, "run") as run_mock:
                    code = policy.main()
                self.assertEqual(code, 1)
                self.assertIn(expected_text, stderr.getvalue())
                self.assertNotIn("non-default override active", stderr.getvalue())
                run_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
