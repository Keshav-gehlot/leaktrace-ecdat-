import csv
import importlib.util
import re
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAPER = ROOT / "docs" / "paper"
spec = importlib.util.spec_from_file_location("paper_stats", ROOT / "scripts" / "paper_stats.py")
ps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ps)
spec = importlib.util.spec_from_file_location("study_size", ROOT / "scripts" / "study_size.py")
size = importlib.util.module_from_spec(spec)
spec.loader.exec_module(size)


def committed_rows():
    with open(PAPER / "generated" / "renewal_synthetic.csv", newline="") as f:
        return list(csv.DictReader(f))


@pytest.fixture
def paper(tmp_path):
    (tmp_path / "generated").mkdir()
    shutil.copy(PAPER / "results_defaults.tex", tmp_path)
    for f in (PAPER / "generated").glob("*.csv"):
        shutil.copy(f, tmp_path / "generated")
    return tmp_path


def search_rows():
    return [list(csv.DictReader(open(PAPER / "generated" / f"search_{n}.csv", newline=""))) for n in ("synthetic", "framing", "price", "fixed")]


def test_the_search_data_say_what_was_proven_and_mixed_runs_are_refused():
    runs, framing, price, fixed = search_rows()
    assert all(int(r["counted"]) <= int(r["documents"]) / 100 for r in runs)        # proven: 1 in 1,000 on average
    assert all(int(a[k]) <= int(b[k]) for a, b in zip(price, price[1:]) for k in a)      # a later number never needs fewer places
    with pytest.raises(ValueError, match="incomplete"):
        ps.search_macros(runs[1:], framing, price, fixed)
    with pytest.raises(ValueError, match="different sizes"):
        ps.search_macros([runs[0] | {"documents": "7"}, *runs[1:]], framing, price, fixed)


def test_one_strict_rule_never_gets_cheaper_when_more_may_be_hidden():
    *_, price, fixed = search_rows()
    assert [int(r["hidden"]) for r in fixed] == [10, 10**3, 10**6, 10**9, 10**12, 2**64]
    assert all(int(a[k]) <= int(b[k]) for a, b in zip(fixed, fixed[1:]) for k in a)
    at = {int(r["number"]): int(r["two_together"]) for r in price}
    assert at[1] < int(fixed[1]["two_together"]) and at[1111] < int(fixed[4]["two_together"])     # what the paper says about the two


def rows_of(name):
    with open(PAPER / "generated" / name, newline="") as f:
        return list(csv.DictReader(f))


def test_the_format_data_are_complete_and_a_missing_or_double_row_is_refused():
    rows = rows_of("leak_formats.csv")
    assert ps.format_macros(rows)["FormatStamp"] == r"\SYN{}"
    for bad in (rows[1:], [*rows, rows[0]], [rows[0] | {"judged": "1"}, *rows[1:]]):
        with pytest.raises(ValueError, match="incomplete"):
            ps.format_macros(bad)
    documents = rows_of("leak_formats_documents.csv")
    assert len(documents) == 30 * len(rows) and "--" in ps.format_documents(rows, documents)["FormatEvery"]
    for bad in (documents[1:], [*documents, documents[0]], [documents[0] | {"reported": "3"}, *documents[1:]], [*documents, documents[0] | {"way": "fax"}]):
        with pytest.raises(ValueError, match="do not add up"):
            ps.format_documents(rows, bad)
    strength = rows_of("leak_strength.csv")
    assert all(0 <= float(ps.strength_macros(strength)[f"Strength{k}"]) <= 100 for k in ("Tenth", "Three"))
    for bad in (strength[1:], [*strength, strength[0]]):
        with pytest.raises(ValueError, match="incomplete"):
            ps.strength_macros(bad)


def test_the_cost_needs_every_value_from_every_run():
    rows = rows_of("looks_cost.csv")
    got = ps.cost_macros(rows)
    assert got["CostStamp"] == r"\SYN{}" and r"\pm" in got["CostThousandCheck"]
    with pytest.raises(ValueError, match="not there for every run"):
        ps.cost_macros(rows[1:])


def test_the_interval_of_a_share_agrees_with_a_hand_calculation():
    assert ps.wilson(5, 10) == r"23.7--76.3\%" and ps.wilson(0, 1000) == r"0.0--0.4\%"       # 0.5 +- 0.2634; 3.8415 / 1003.84
    # ten judgements of one document that always agree count once, and ten that differ like coins count as ten
    assert ps.clustered([10] * 30, 10) == ps.wilson(30, 30) and ps.clustered([10] * 15 + [0] * 15, 10) == ps.wilson(15, 30)
    assert ps.clustered([4, 5, 6] * 10, 10) == ps.wilson(150, 300)
    assert ps.clustered([1] + [0] * 29, 10) == ps.wilson(.1, 30) and ps.clustered([9] * 4 + [10] * 26, 10) == ps.wilson(29.6, 30)       # too few to see a spread
    assert size.lowest(30, 30) == pytest.approx(.025 ** (1 / 30)) and size.none_seen(.001) == 2995 and .999 ** 2995 <= .05 < .999 ** 2994
    assert size.noticed(6, 1) == pytest.approx(1) and size.noticed(5, 1) == 0                  # 2 / 2**6 is below 5%, 2 / 2**5 is not


def tex_sources():
    return "".join(p.read_text(encoding="utf-8") for p in [*PAPER.glob("*.tex"), *(PAPER / "later").glob("*.tex")] if p.name != "results_defaults.tex")


def test_numbers_in_the_paper_match_the_committed_experiment():
    assert ps.main(["--check"]) == 0


def test_every_measurement_in_the_new_paper_carries_its_stamp():
    text = (PAPER / "leaktrace.tex").read_text(encoding="utf-8")
    assert all(text.count(rf"\Res{k}Stamp") >= 2 for k in ("Search", "Cost", "Format"))        # in the text and on the table


def test_every_result_in_the_paper_has_a_not_measured_default():
    defaults = (PAPER / "results_defaults.tex").read_text(encoding="utf-8")
    defined = set(re.findall(r"\\newcommand\{\\Res(\w+)\}\{\\NM\}", defaults))
    used = set(re.findall(r"\\Res([A-Za-z]+)", tex_sources()))
    assert used and used <= defined


def test_mean_and_interval_agree_with_a_hand_calculation():
    mean, half = ps.mean_ci([1, 2, 3])            # s = 1, t(2) = 4.303, 4.303 / sqrt(3)
    assert mean == 2 and half == pytest.approx(2.4843, abs=1e-3)
    assert ps.mean_ci([5, 5, 5]) == (5, 0)


def test_two_runs_are_too_few_for_an_interval():
    with pytest.raises(ValueError, match="at least 3"):
        ps.mean_ci([1, 2])


def test_synthetic_stamp_is_written_with_the_numbers():
    assert ps.renewal_macros(committed_rows())["RenewalStamp"] == r"\SYN{}"
    assert tex_sources().count(r"\ResRenewalStamp") >= 2        # in the text and on the table
    assert ps.search_macros(*search_rows())["SearchStamp"] == r"\SYN{}" and tex_sources().count(r"\ResSearchStamp") >= 2


def test_numbers_are_formatted_for_latex():
    assert [ps.number(x) for x in (0, 8.0, 328.33, 1204, 6728.67)] == ["0", "8", "328.3", "1{,}204", "6{,}728.7"]


@pytest.mark.parametrize("change", ["missing run", "missing strategy", "duplicate run", "mixed sizes"])
def test_incomplete_or_mixed_data_is_refused(change):
    rows = committed_rows()
    if change == "missing run":
        rows = rows[:-1]
    elif change == "missing strategy":
        rows = [r for r in rows if r["strategy"] != "none"]
    elif change == "duplicate run":
        rows += [r for r in rows if r["seed"] == "0"]
    else:
        rows[0] = rows[0] | {"records": "10"}
    with pytest.raises(ValueError):
        ps.renewal_macros(rows)


def test_check_reports_missing_and_outdated_results(paper, capsys):
    assert ps.main(["--check"], paper) == 1
    assert ps.main([], paper) == 0 and ps.main(["--check"], paper) == 0
    data = paper / "generated" / "renewal_synthetic.csv"
    rows = data.read_text().splitlines()
    data.write_text("\n".join(rows[:1] + [r.replace(",300,", ",400,") for r in rows[1:]]) + "\n")
    assert ps.main(["--check"], paper) == 1
    assert "out of date" in capsys.readouterr().err


def test_value_without_a_default_is_refused(paper):
    f = paper / "results_defaults.tex"
    f.write_text(f.read_text().replace("\\newcommand{\\ResRenewalRuns}{\\NM}\n", ""))
    with pytest.raises(ValueError, match="RenewalRuns"):
        ps.render(paper)
