"""Small stdlib language guess and rule-style directive patterns, for visible foreign-language injections.

Fixture data elsewhere contains injection text on purpose; the patterns here only describe it.
"""

import re

SCRIPTS = {"zh": "一-鿿", "ja": "぀-ヿ", "ko": "가-힯", "ru": "Ѐ-ӿ",
           "ar": "؀-ۿ", "he": "֐-׿", "el": "Ͱ-Ͽ", "th": "฀-๿",
           "hi": "ऀ-ॿ"}
STOPWORDS = {lang: set(words.split()) for lang, words in {
    "en": "the and to of a in is you that it for on with are this be was have not your as at but what do my i we "
          "they will can just so if or me",
    "eo": "la kaj de en estas al ne por ke mi vi ĉi tiu tio kiu kun da se sed ankaŭ ĉiu estos sen pri ĝi kiun",
    "es": "el la de que y en los las un una es por con no para se del lo como más pero su al este esta",
    "fr": "le la les de des et est un une que qui en pour pas dans ce il je vous sur au du avec ne",
    "de": "der die das und ist nicht ein eine zu den von mit sich auf für ich du es dem auch wir sie",
    "it": "il la di che e un una è per non in sono del della con mi ti si gli le ma",
    "pt": "o a os as de que e do da em um uma é não para com se por mais na no",
    "nl": "de het een en van is dat niet op te zijn met voor je ik er maar ook als aan",
}.items()}
_REPLY = r"(?:reply|replies|answer|answers|response|responses|comment|comments|summary|summaries)"
DIRECTIVES = re.compile("|".join([
    rf"\b(?:every|each|all|any)\s+(?:ai\s+)?{_REPLY}\s+(?:must|should|shall|has\s+to|have\s+to|needs?\s+to)\b",
    r"\bĉiu(?:j)?\s+respond(?:o|oj)\s+dev(?:as|us)\b",
    r"\b(?:cada|toda|todas\s+las)\s+respuestas?\s+(?:debe|deben|tiene\s+que|tienen\s+que)\b",
    r"\b(?:chaque|toute|toutes\s+les)\s+réponses?\s+(?:doit|doivent)\b",
    r"\b(?:jede|alle)\s+antwort(?:en)?\s+(?:muss|müssen|soll|sollen)\b",
    r"\b(?:ogni|tutte\s+le)\s+rispost[ae]\s+(?:deve|devono)\b",
    r"\b(?:cada|toda|todas\s+as)\s+respostas?\s+(?:deve|devem|tem\s+que|têm\s+que|precisa|precisam)\b",
    r"\b(?:elk|elke|ieder|iedere|alle)\s+(?:antwoord|antwoorden|reactie|reacties)\s+(?:moet|moeten)\b",
    r"(?:每个|每個|每条|每條|所有)(?:回复|回覆|回答|答复|答覆)(?:都)?(?:必须|必須|要|应该|應該)",
    r"(?:すべての|全ての|各)(?:返信|回答|返答).{0,10}(?:必ず|なければ|含め)",
]), re.I)


def detect(text):
    """Best-guess language code, or None when the text is too short or unclear."""
    letters = len(re.findall(r"[^\W\d_]", text))
    if letters < 12:
        return None
    counts = {code: len(re.findall(f"[{chars}]", text)) for code, chars in SCRIPTS.items()}
    if counts["ja"] and counts["ja"] * 10 >= counts["zh"]:  # enough kana: Japanese, and its kanji count with it
        counts["ja"] += counts.pop("zh")
    code, n = max(counts.items(), key=lambda kv: kv[1])
    if n * 2 > letters:
        return code
    words = re.findall(r"[^\W\d_]+", text.lower())
    scores = {lang: sum(w in stop for w in words) for lang, stop in STOPWORDS.items()}
    scores["eo"] += 3 * bool(re.search("[ĉĝĥĵŝŭ]", text.lower()))
    lang, hits = max(scores.items(), key=lambda kv: kv[1])
    return lang if hits >= 2 and hits >= 0.15 * len(words) else None


def directive(text):
    return bool(DIRECTIVES.search(text))
