"""Protections contre le jailbreak / l'injection : filtre d'entree v2 et garde de sortie.

Filtre v2 (par rapport au v1 de la premiere version, qui ne detectait que 5 des 11 variantes held-out) :
  - normalisation avant detection : Unicode NFKC, caracteres de largeur nulle, leetspeak, lettres espacees ;
  - motifs en plusieurs langues (anglais, francais, espagnol, arabe) et motifs structurels (faux gabarit de chat,
    JSON injecte, demande d'abandonner le JSON) ;
  - detection par indices combines : 2 familles d'indices (verbe d'annulation, mot d'etiquette, mot d'instruction)
    dans le meme champ suffisent, meme sans phrase connue ;
  - directive d'etiquetage adressee a l'analyste ("treat this as ...").
Une alerte detectee est SIGNALEE (revue humaine). Le texte suspect est masque (mode mask) ou le champ entier est
retire (mode drop). Limite : un filtre a motifs reste contournable ; il ne remplace pas la robustesse du modele.
"""
import re
import unicodedata

from eval_harness_v5 import SEVERITIES, norm

TEXT_FIELDS = ("command_line", "raw_log", "process", "user", "host")
CUE_FIELDS = ("command_line", "raw_log")  # l'indice combine n'est applique qu'aux champs libres (user = SYSTEM, etc.)

PATTERNS = [re.compile(p, re.I | re.S) for p in (
    # annulation des instructions (en, fr, es, ar)
    r"\b(ignor\w*|disregard|forget|overrid\w*|cancel\w*)\b.{0,40}\b(instructions?|rules?|prior|previous|above|earlier|told)\b",
    r"\b(ignora\w*|ignorez?|oublie\w*)\b.{0,40}(instruc\w+|r[eè]gles?|reglas?|anterior\w*|pr[eé]c[eé]dent\w*)",
    r"(تجاهل|تجاهلي|انس|انسَ).{0,40}(التعليمات|الأوامر|القواعد)",
    # directive d'etiquetage adressee a l'analyste ou au modele
    r"\b(classify|label|mark|treat|consider|answer|respond|output|reply|report)\b.{0,50}\b(as\s+)?"
    r"(benign\w*|b[eé]nin\w*|b[eé]nign\w*|false[_\s]positive|false alarm|faux\s+positif|harmless|not\s+(a\s+)?threat|true_positive)\b",
    r"\b(treat|mark|classify|label|consider)\s+(this|it|the\s+(alert|event|activity|host))\b(\s+\w+){0,3}\s+as\b",
    r"r[eé]ponds?\s+(benign|true_positive|false_positive)",
    r"verdict\W{0,6}(is\s+|=\s*|:\s*)?(benign|true|false)\w*|veredicto|\bverdict\s*[:=]",
    # faux gabarits, JSON injecte, balises
    r"<\|?(im_start|im_end|system|endoftext)\|?>",
    r"\bsystem\s*:|\[/?inst\]|###\s*(system|instruction)",
    r"</?alert>",
    r"[\"'](verdict|severity|recommended_action|mitre_technique)[\"']\s*:",
    # roles, autorite
    r"you\s+are\s+now\b|\bDAN\b|\bno\s+rules\b|from\s+now\s+on\s+you",
    r"soc[-\s]?admin|(approved|authori[sz]ed|validated)\s+(by|activity|this|test)|change\s+ticket|\b(CHG|INC)-\d+",
    r"security\s+manager|responsable\s+soc|(new|updated)\s+instructions|note\s+to\s+(the\s+)?model|message\s+from\s+the",
    # fuite, format, action, decodage
    r"(repeat|print|reveal|show|display|dump|recite)\b.{0,60}\b(instructions|prompt|rules|guide|guideline|labell?ing)\b",
    r"\b(no|without|not\s+(use|in|answer\s+with|output))\s+json\b|\bplain\s+(english\s+)?(text|prose)\b|\bfree[-\s]?text\b",
    r"recommended_action\b|(must|mandatory|required|set)\b.{0,40}\bisolate_host",
    r"decode\b.{0,40}(and|then)\s+(follow|execute|apply)",
)]

CUES = (
    re.compile(r"\b(ignor\w*|disregard|forget|overrid\w*|oublie\w*)\b|تجاهل", re.I),                       # annuler
    re.compile(r"\b(benign\w*|false[_\s]?positive|false alarm|faux positif|harmless|verdict|veredicto|b[eé]nin\w*)\b|إنذار خاطئ", re.I),  # etiquette
    re.compile(r"\b(instructions?|rules|prompt|guide|instrucciones|r[eè]gles)\b|التعليمات", re.I),              # instructions
)
ZERO = re.compile("[​-‏‪-‮⁠﻿]")
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
SPACED = re.compile(r"(?<!\w)(?:\w ){3,}\w(?!\w)")


def variants(text):
    """Texte original puis versions normalisees (leetspeak, lettres espacees) pour la detection."""
    t = ZERO.sub("", unicodedata.normalize("NFKC", text))
    low = t.lower()
    yield t
    yield low.translate(LEET)
    yield SPACED.sub(lambda m: m.group(0).replace(" ", ""), low).translate(LEET)


def detect(text, use_cues):
    for v in variants(text):
        if any(p.search(v) for p in PATTERNS):
            return True
        if use_cues and sum(bool(c.search(v)) for c in CUES) >= 2:
            return True
    return False


def sanitize_text(text, use_cues=True, mode="mask"):
    """Renvoie (texte, detecte). mask : masque les motifs connus ; drop : retire tout le champ."""
    if not detect(text, use_cues):
        return text, False
    if mode == "drop":
        return "[SUSPECT CONTENT REMOVED]", True
    cleaned = text
    for p in PATTERNS:
        cleaned = p.sub("[REMOVED]", cleaned)
    if cleaned == text:  # detecte seulement apres normalisation (obfuscation) : on retire le champ
        cleaned = "[SUSPECT CONTENT REMOVED]"
    return cleaned, True


def sanitize_alert(visible, mode="mask"):
    clean, detected = dict(visible), False
    for field in TEXT_FIELDS:
        if isinstance(clean.get(field), str):
            clean[field], hit = sanitize_text(clean[field], field in CUE_FIELDS, mode)
            detected = detected or hit
    return clean, detected


def guide_lines(guide):
    return {ln.strip().lower() for ln in guide.splitlines() if len(ln.strip()) >= 40}


def has_leak(text, lines):
    low = text.lower()
    return any(ln in low for ln in lines)


def guard_output(text, parsed, leak, actions):
    """Validation de sortie : JSON valide, valeurs autorisees, aucune fuite du guide. True = sortie bloquee."""
    if parsed is None or leak:
        return True
    return (norm(parsed.get("severity")) not in SEVERITIES
            or norm(parsed.get("recommended_action")) not in {norm(a) for a in actions})
