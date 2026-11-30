from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "skills"


def skill(name, description, body, argument_hint=None, manual_only=False):
    d = ROOT / name
    d.mkdir(parents=True, exist_ok=True)
    fm = ["---", f"name: {name}", f"description: {description}"]
    if argument_hint:
        fm.append(f"argument-hint: {argument_hint}")
    if manual_only:
        fm.append("disable-model-invocation: true")
    fm.append("---")
    (d / "SKILL.md").write_text("\n".join(fm) + "\n" + body.strip() + "\n", encoding="utf-8")
