from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier


def main() -> None:
    df = pd.read_csv(Path("training") / "aegis_dataset.csv")
    word = TfidfVectorizer(analyzer="word", ngram_range=(1, 3), min_df=1)
    char = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=1)
    x_word = word.fit_transform(df["text"])
    x_char = char.fit_transform(df["text"])
    x = __import__("numpy").hstack([x_word.toarray(), x_char.toarray()])
    y = df["label"].values

    model = SGDClassifier(loss="log_loss", random_state=42)
    model.fit(x, y)

    models = Path("aegis") / "models"
    models.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, models / "sentinel_model.joblib")
    joblib.dump(word, models / "vectorizer_word.joblib")
    joblib.dump(char, models / "vectorizer_char.joblib")
    print("Sentinel artifacts written to aegis/models")


if __name__ == "__main__":
    main()
