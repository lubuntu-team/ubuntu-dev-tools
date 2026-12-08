# test_reverse_depends.py - Test suite for reverse-depends
#
# Copyright (C) 2026, Nadzeya Hutsko <nadzeya.hutsko@canonical.com>
#
# Permission to use, copy, modify, and/or distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
# REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
# INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
# LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
# OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
# PERFORMANCE OF THIS SOFTWARE.

"""Test suite for the reverse-depends script"""

import importlib.machinery
import importlib.util
import os
import unittest
from unittest import mock


def _load_reverse_depends():
    script_path = os.path.join(os.path.dirname(__file__), "..", "..", "reverse-depends")
    script_path = os.path.abspath(script_path)
    loader = importlib.machinery.SourceFileLoader("reverse_depends", script_path)
    spec = importlib.util.spec_from_loader("reverse_depends", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


reverse_depends = _load_reverse_depends()


class DisplayVerboseTestCase(unittest.TestCase):
    """Tests for display_verbose output when no reverse dependencies are found"""

    @staticmethod
    def _format_calls(mock_info):
        return [
            c.args[0] % c.args[1:] if len(c.args) > 1 else c.args[0]
            for c in mock_info.call_args_list
        ]

    def test_no_results_at_all(self):
        """Empty values dict prints 'No reverse dependencies found'"""
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("some-package", {})
        mock_info.assert_called_once_with("No reverse dependencies found")

    def test_results_filtered_out(self):
        """Package present in values but with empty data prints filtered message"""
        # Simulate the case where rdeps exist but are all filtered out (e.g. by
        # -R), so build_results populates `result[package] = {}` when all fields
        # are filtered
        values = {"r-cran-bdgraph": {}}
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("r-cran-bdgraph", values)
        mock_info.assert_called_once_with("No reverse dependencies found with the current filters")

    def test_results_found(self):
        """Non-empty results are displayed without the 'not found' messages"""
        values = {
            "r-cran-bdgraph": {
                "Reverse-Depends": [{"Package": "r-cran-qgraph", "Architectures": ["amd64"]}]
            }
        }
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("r-cran-bdgraph", values)
        calls = [str(c) for c in mock_info.call_args_list]
        self.assertFalse(
            any("No reverse dependencies found" in c for c in calls),
            "Should not print 'no rdeps' message when results exist",
        )

    def test_arch_all_mixed_with_arch_any(self):
        """Arch-All packages get [all] and do not pollute all_archs"""
        values = {
            "libswt-gtk-4-jni": {
                "Reverse-Depends": [
                    {"Package": "libswt-gtk-4-java", "Architectures": ["amd64", "arm64", "s390x"]},
                    {"Package": "only-amd64-pkg", "Architectures": ["amd64"]},
                    {
                        "Package": "stegosuite",
                        "Architectures": ["amd64", "arm64", "armhf", "i386", "s390x"],
                        "Arch-All": True,
                    },
                ]
            }
        }
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("libswt-gtk-4-jni", values)
        self.assertEqual(
            self._format_calls(mock_info),
            [
                "Reverse-Depends",
                "===============",
                "* libswt-gtk-4-java",
                "* only-amd64-pkg [amd64]",
                "* stegosuite [all]",
                "",
                "Packages without architectures listed are reverse-dependencies in: "
                "amd64, arm64, s390x",
            ],
        )

    def test_arch_all_single_architecture(self):
        """Specific-architecture query (-a s390x) displays [all] without Architectures key"""
        values = {
            "libswt-webkit-gtk-4-jni": {
                "Reverse-Depends": [
                    {"Package": "biglybt", "Arch-All": True},
                    {"Package": "davmail", "Arch-All": True},
                ],
                "Reverse-Recommends": [{"Package": "tuxguitar", "Arch-All": True}],
            }
        }
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("libswt-webkit-gtk-4-jni", values)
        self.assertEqual(
            self._format_calls(mock_info),
            [
                "Reverse-Depends",
                "===============",
                "* biglybt [all]",
                "* davmail [all]",
                "",
                "Reverse-Recommends",
                "==================",
                "* tuxguitar [all]",
                "",
            ],
        )

    def test_only_arch_all_omits_footer(self):
        """When all rdeps are Arch-All in -a any mode, the all_archs footer is omitted"""
        values = {
            "libswt-webkit-gtk-4-jni": {
                "Reverse-Depends": [
                    {
                        "Package": "biglybt",
                        "Architectures": ["amd64", "arm64", "i386", "s390x"],
                        "Arch-All": True,
                    }
                ]
            }
        }
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("libswt-webkit-gtk-4-jni", values)
        self.assertEqual(
            self._format_calls(mock_info),
            ["Reverse-Depends", "===============", "* biglybt [all]", ""],
        )

    def test_legacy_response_without_arch_all(self):
        """Responses from an older server without Arch-All remain unchanged"""
        values = {
            "pkg-a": {
                "Reverse-Depends": [
                    {"Package": "pkg-b", "Architectures": ["amd64", "arm64"]},
                    {"Package": "pkg-c", "Architectures": ["amd64"]},
                ]
            }
        }
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("pkg-a", values)
        self.assertEqual(
            self._format_calls(mock_info),
            [
                "Reverse-Depends",
                "===============",
                "* pkg-b",
                "* pkg-c [amd64]",
                "",
                "Packages without architectures listed are reverse-dependencies in: amd64, arm64",
            ],
        )

    def test_src_dependency_alignment_with_arch_all(self):
        """src: query with Dependency aligns (for ...) after [all]"""
        values = {
            "src:swt4-gtk": {
                "Reverse-Depends": [
                    {
                        "Package": "biglybt",
                        "Architectures": ["amd64", "i386", "s390x"],
                        "Arch-All": True,
                        "Dependency": "libswt-webkit-gtk-4-jni",
                    },
                    {
                        "Package": "libeclipse-ui-ide-java",
                        "Architectures": ["amd64", "i386", "s390x"],
                        "Arch-All": True,
                        "Dependency": "libswt-gtk-4-java",
                    },
                ]
            }
        }
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("src:swt4-gtk", values)
        self.assertEqual(
            self._format_calls(mock_info),
            [
                "Reverse-Depends",
                "===============",
                "* biglybt [all]                 (for libswt-webkit-gtk-4-jni)",
                "* libeclipse-ui-ide-java [all]  (for libswt-gtk-4-java)",
                "",
            ],
        )

    def test_recursive_arch_all(self):
        """Nested recursive results propagate [all] and stop on cycles"""
        values = {
            "pkg-root": {
                "Reverse-Depends": [{"Package": "pkg-mid", "Architectures": ["amd64", "arm64"]}]
            },
            "pkg-mid": {
                "Reverse-Depends": [
                    {
                        "Package": "pkg-leaf",
                        "Architectures": ["amd64", "arm64", "i386"],
                        "Arch-All": True,
                    }
                ]
            },
            "pkg-leaf": {
                "Reverse-Depends": [{"Package": "pkg-mid", "Architectures": ["amd64", "arm64"]}]
            },
        }
        with mock.patch.object(reverse_depends.Logger, "info") as mock_info:
            reverse_depends.display_verbose("pkg-root", values)
        self.assertEqual(
            self._format_calls(mock_info),
            [
                "Reverse-Depends",
                "===============",
                "* pkg-mid",
                "  * pkg-leaf [all]",
                "    * pkg-mid",
                "",
                "Packages without architectures listed are reverse-dependencies in: amd64, arm64",
            ],
        )


if __name__ == "__main__":
    unittest.main()
