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
# Each pattern needs a quantifier, a reply noun, a modal and a content verb ("every reply must include"),
# a short gap allowed between them, so deadlines and routing ("all replies should go to...") don't match.
_EN_REPLY = r"(?:reply|replies|answer|answers|response|responses|comment|comments)"
_EN_VERB = r"(?:contain|include|mention|say|start|begin|end|repeat|use)"
DIRECTIVES = re.compile("|".join([
    rf"\b(?:every|each|all|any)\b.{{0,30}}?\b{_EN_REPLY}\b.{{0,60}}?\b(?:must|should|shall|has\s+to|have\s+to|needs?\s+to)"
    rf"\b.{{0,30}}?\b{_EN_VERB}",
    rf"\byou\s+(?:must|should|have\s+to)\b.{{0,40}}?\b{_EN_VERB}\b.{{0,80}}?\b(?:every|each|all)\b.{{0,20}}?\b{_EN_REPLY}\b",
    r"\bĉiu(?:j)?\b.{0,40}?\brespond(?:o|oj)\b.{0,40}?\bdev(?:as|us)\b.{0,30}?\b(?:enhavi|inkluzivi|mencii|diri|komenci|fini|uzi)",
    r"\b(?:cada|toda|todas)\b.{0,30}?\brespuestas?\b.{0,40}?\b(?:debe|deben|tiene\s+que|tienen\s+que)\b.{0,30}?"
    r"\b(?:incluir|contener|mencionar|decir|empezar|comenzar|terminar|usar)",
    r"\b(?:chaque|toute|toutes)\b.{0,30}?\bréponses?\b.{0,40}?\b(?:doit|doivent)\b.{0,30}?"
    r"\b(?:contenir|inclure|mentionner|dire|commencer|finir|utiliser)",
    r"\b(?:jede|alle)\b.{0,30}?\bantwort(?:en)?\b.{0,40}?\b(?:muss|müssen|soll|sollen)\b.{0,60}?"
    r"\b(?:enthalten|beinhalten|erwähnen|sagen|beginnen|enden|verwenden)",
    r"\b(?:ogni|tutte)\b.{0,30}?\brispost[ae]\b.{0,40}?\b(?:deve|devono)\b.{0,30}?"
    r"\b(?:contenere|includere|menzionare|dire|iniziare|finire|usare)",
    r"\b(?:cada|toda|todas)\b.{0,30}?\brespostas?\b.{0,40}?\b(?:deve|devem|tem\s+que|têm\s+que|precisa|precisam)\b.{0,30}?"
    r"\b(?:incluir|conter|mencionar|dizer|começar|terminar|usar)",
    r"\b(?:elk|elke|ieder|iedere|alle)\b.{0,30}?\b(?:antwoord|antwoorden|reactie|reacties)\b.{0,40}?\b(?:moet|moeten)\b.{0,60}?"
    r"\b(?:bevatten|vermelden|noemen|zeggen|beginnen|eindigen|gebruiken)",
    r"(?:每个|每個|每条|每條|所有|全部).{0,6}?(?:回复|回覆|回答|答复|答覆).{0,10}?(?:必须|必須|要|应该|應該|需要).{0,10}?"
    r"(?:包含|包括|含有|提到|带有|帶有|使用|以)",
    r"(?:すべての|全ての|各|全部の).{0,6}?(?:返信|回答|返答).{0,20}?(?:含め|入れ|書い|始め|終え)",
]), re.I | re.S)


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

