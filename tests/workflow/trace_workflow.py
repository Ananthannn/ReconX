"""Walk a log file through ReconX step by step, printing each step's INPUT and OUTPUT.
The OUTPUT of one step is exactly the INPUT of the next, so you can see how the data changes.

Run from the project root:
    python tests/workflow/trace_workflow.py                          # bundled sample, no AI (fast)
    python tests/workflow/trace_workflow.py path/to/any.log          # your own file
    python tests/workflow/trace_workflow.py path/to/any.log --ai     # also run the AI crews (needs Ollama)
"""

import argparse
import json
import sys
import tempfile
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # so `modules`, `config` can be imported
warnings.filterwarnings("ignore")

import pandas as pd  # noqa: E402

from config import settings  # noqa: E402
from modules import detection_engine, log_processor  # noqa: E402
from modules.data_profile import profile_table  # noqa: E402

WIDTH = 100
step_number = 0


def show(label: str, thing, rows: int = 4, chars: int = 900) -> None:
    """Print a DataFrame / text / JSON-able object in a short, readable form."""
    print(f"  {label}:")
    if isinstance(thing, pd.DataFrame):
        text = f"[{len(thing)} rows x {len(thing.columns)} columns]\n" + thing.head(rows).to_string(max_colwidth=38)
    elif isinstance(thing, str):
        text = thing
    else:
        text = json.dumps(thing, indent=1, default=str)
    lines = text.splitlines()
    clipped = "\n".join(lines)[:chars] + (" ...[cut]" if len("\n".join(lines)) > chars else "")
    print("    " + clipped.replace("\n", "\n    "))


def step(title: str, who: str, inp, out, in_label="INPUT", out_label="OUTPUT", rows: int = 4) -> None:
    global step_number
    step_number += 1
    print("\n" + "=" * WIDTH)
    print(f"STEP {step_number}: {title}   [{who}]")
    print("=" * WIDTH)
    show(in_label, inp, rows)
    print("  " + "-" * 40)
    show(out_label, out, rows)
    print("\n  v  this OUTPUT becomes the INPUT of the next step\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("file", nargs="?", default=str(settings.DATA_DIR / "sample_generic_logs.csv"))
    parser.add_argument("--ai", action="store_true", help="also run the AI crews (needs Ollama running)")
    args = parser.parse_args()

    # 1. read the file ---------------------------------------------------------------------------
    raw = log_processor.load_table(args.file, args.file)
    step("Read the file", "Python: log_processor.load_table", f"file on disk: {args.file}", raw)

    # 2. clean the original ----------------------------------------------------------------------
    cleaned = log_processor.clean_original(raw)
    step("Clean the original (same columns, tidied)", "Python: log_processor.clean_original", raw, cleaned)
    print(f"  (this cleaned table is what the 'Download cleaned original data' button gives you)\n")

    # 3. profile for the AI ----------------------------------------------------------------------
    profile = profile_table(cleaned)
    step("Describe the data as text", "Python: data_profile.profile_table", cleaned, profile, out_label="OUTPUT (text the preprocessing crew reads)")

    # 4. decide which column is what -------------------------------------------------------------
    mapping = log_processor.detect_mapping(cleaned)
    if args.ai:
        from modules import preprocessing_manager

        mapping, report, notes = preprocessing_manager.preprocess(cleaned)
        step("Crew 1 decides which column is what", "AI: Data Preprocessor, then Python validates", profile,
             {"log_type": report.log_type if report else None, "summary": report.summary if report else None, "mapping": mapping, "notes": notes},
             in_label="INPUT (the profile text above)")
    else:
        step("Decide which column is what", "Python rules (use --ai to let Crew 1 do this)", profile, {k: v for k, v in mapping.items() if v},
             in_label="INPUT (the profile text above)")

    # 5. reshape ---------------------------------------------------------------------------------
    logs = log_processor.normalize_logs(cleaned, mapping)
    step("Reshape into the standard analyst table", "Python: log_processor.normalize_logs", {"cleaned table": f"{len(cleaned)} rows", "mapping": {k: v for k, v in mapping.items() if v}}, logs)
    print("  note: 'status' (failed/success/info) and 'category' (denied, crash, restart...) were worked out by Python from levels and message words.\n")

    # 6. detection rules -------------------------------------------------------------------------
    alerts, rule_notes = detection_engine.detect_with_notes(logs)
    step("Apply the 8 detection rules", "Python: detection_engine.detect_with_notes", logs,
         [f"[{a.severity}] {a.rule}: {a.summary}" for a in alerts[:8]] + ([f"... and {len(alerts) - 8} more alerts"] if len(alerts) > 8 else []) + [f"NOTE: {n}" for n in rule_notes],
         out_label=f"OUTPUT ({len(alerts)} alerts, each carries its evidence rows)")

    # 7. incidents -------------------------------------------------------------------------------
    incidents = detection_engine.group_incidents(alerts)
    step("Group alerts into incidents", "Python: detection_engine.group_incidents", f"{len(alerts)} alerts",
         [f"{i.id} [{i.severity}] {i.summary}" for i in incidents[:8]], out_label=f"OUTPUT ({len(incidents)} incidents)")

    # 8. the exact text the analysts get ---------------------------------------------------------
    from modules import investigation_manager

    prompt = investigation_manager._alerts_for_prompt(alerts)
    step("Trim incidents into the analysts' prompt", "Python: investigation_manager._alerts_for_prompt", f"{len(incidents)} incidents", prompt,
         out_label=f"OUTPUT ({len(prompt)} characters: this is all the analyst agents ever see)")

    # 9. analyst crew ----------------------------------------------------------------------------
    result = None
    if args.ai:
        context = f"{report.log_type}. {report.summary}" if report else ""
        result = investigation_manager.run_investigation(alerts, data_context=context)
        out = result.to_dict()
        step("Analyst crew investigates", "AI: Threat Investigator -> Risk Analyst -> Security Advisor", prompt, out,
             in_label="INPUT (the prompt text above)")
    else:
        print("\n" + "=" * WIDTH + "\nSTEP 9: Analyst crew investigates   [AI]\n" + "=" * WIDTH)
        print("  skipped (run with --ai). It would take the prompt above and return:")
        print("    threat: summary, attack_patterns, evidence  ->  risk: risk_level, reasoning, possible_impact")
        print("    ->  advice: recommendations, preventive_actions, incident_summary\n")

    # 10. save and read back ---------------------------------------------------------------------
    if result:
        from modules import database_manager

        settings.DATABASE_PATH = Path(tempfile.mkdtemp()) / "trace.db"  # temporary database, your history is untouched
        new_id = database_manager.save_investigation(len(logs), alerts, result)
        stored = database_manager.get_investigation(new_id)
        step("Save to the SQLite history", "Python: database_manager", f"{len(logs)} logs, {len(alerts)} alerts, AI result",
             {"id": stored["id"], "created_at": stored["created_at"], "risk": stored["risk"]["risk_level"], "alerts_stored": len(stored["alerts"])},
             out_label="OUTPUT (read back from a temporary database)")

    print("=" * WIDTH + f"\nDONE. {step_number} steps traced.\n")


if __name__ == "__main__":
    main()
