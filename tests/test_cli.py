import subprocess
import sys

import pytest

from nac import cli


def test_help_works_without_later_modules():
    # Every subcommand imports its module lazily, so --help never pulls them in.
    code = "import sys, nac.cli; nac.cli.build_parser(); print(sorted(m for m in sys.modules if m.startswith('nac')))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "['nac', 'nac.cli']"


@pytest.mark.parametrize("argv", [["--help"], ["lab", "--help"], ["coa", "--help"]])
def test_help_exits_zero(argv):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 0


def test_coa_needs_exactly_one_action():
    with pytest.raises(SystemExit) as exc:
        cli.main(["coa", "--mac", "02:00:00:00:00:22"])
    assert exc.value.code == 2
    with pytest.raises(SystemExit):
        cli.main(["coa", "--mac", "02:00:00:00:00:22", "--disconnect", "--filter-id", "QUARANTINE"])
