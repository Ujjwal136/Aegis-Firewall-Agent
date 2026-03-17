import joblib
from pathlib import Path


def main() -> None:
    model_path = Path("aegis") / "models" / "redactor_ner_model.joblib"
    model_path.parent.mkdir(parents=True, exist_ok=True)
    # Placeholder model object for optional loading path.
    joblib.dump({"name": "placeholder-ner", "version": 1}, model_path)
    print(f"Redactor model placeholder written: {model_path}")


if __name__ == "__main__":
    main()
