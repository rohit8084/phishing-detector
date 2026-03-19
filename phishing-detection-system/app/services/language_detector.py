"""
Language Detection & Translation Service
Supports: English, Hindi, Telugu, Tamil, Bengali, and other Indian languages.
Uses langdetect for detection and deep-translator for translation.
"""

import re
import logging
from typing import Dict

logger = logging.getLogger(__name__)

# Language code to name mapping
LANGUAGE_NAMES = {
    "en": "English",
    "hi": "Hindi",
    "te": "Telugu",
    "ta": "Tamil",
    "bn": "Bengali",
    "ml": "Malayalam",
    "kn": "Kannada",
    "mr": "Marathi",
    "gu": "Gujarati",
    "pa": "Punjabi",
    "ur": "Urdu",
    "fr": "French",
    "de": "German",
    "es": "Spanish",
    "ar": "Arabic",
    "zh-cn": "Chinese",
    "ja": "Japanese",
    "ko": "Korean",
}

INDIAN_LANGUAGES = {"hi", "te", "ta", "bn", "ml", "kn", "mr", "gu", "pa", "ur"}

def _detect_by_unicode(text: str) -> str | None:
    """Fast Unicode-range based detection for Indian scripts."""
    devanagari = len(re.findall(r'[\u0900-\u097F]', text))
    telugu     = len(re.findall(r'[\u0C00-\u0C7F]', text))
    tamil      = len(re.findall(r'[\u0B80-\u0BFF]', text))
    bengali    = len(re.findall(r'[\u0980-\u09FF]', text))
    malayalam  = len(re.findall(r'[\u0D00-\u0D7F]', text))
    kannada    = len(re.findall(r'[\u0C80-\u0CFF]', text))
    gujarati   = len(re.findall(r'[\u0A80-\u0AFF]', text))
    gurmukhi   = len(re.findall(r'[\u0A00-\u0A7F]', text))

    scores = {
        "hi": devanagari,
        "te": telugu,
        "ta": tamil,
        "bn": bengali,
        "ml": malayalam,
        "kn": kannada,
        "gu": gujarati,
        "pa": gurmukhi,
    }
    best = max(scores, key=scores.get)
    if scores[best] > 2:
        return best
    return None


def detect_language(text: str) -> tuple[str, str]:
    """
    Detect the language of the given text.
    Returns (language_code, language_name).
    """
    # First try Unicode range detection (fast, reliable for Indian scripts)
    unicode_lang = _detect_by_unicode(text)
    if unicode_lang:
        return unicode_lang, LANGUAGE_NAMES.get(unicode_lang, unicode_lang)

    # Fall back to langdetect
    try:
        from langdetect import detect, LangDetectException
        lang_code = detect(text)
        lang_name = LANGUAGE_NAMES.get(lang_code, lang_code.capitalize())
        return lang_code, lang_name
    except Exception:
        return "en", "English"


def translate_to_english(text: str, source_lang: str) -> str:
    """
    Translate text from source_lang to English using deep-translator.
    Falls back to original text if translation fails.
    """
    if source_lang == "en":
        return text
    try:
        from deep_translator import GoogleTranslator
        # deep-translator supports chunks; email bodies can be large
        max_chunk = 4500
        if len(text) <= max_chunk:
            translated = GoogleTranslator(source=source_lang, target="en").translate(text)
            return translated or text
        else:
            # Chunk translation
            chunks = [text[i:i+max_chunk] for i in range(0, len(text), max_chunk)]
            translated_chunks = []
            for chunk in chunks:
                t = GoogleTranslator(source=source_lang, target="en").translate(chunk)
                translated_chunks.append(t or chunk)
            return " ".join(translated_chunks)
    except Exception as e:
        logger.warning(f"Translation failed ({source_lang}→en): {e}")
        return text


def detect_and_translate(text: str) -> Dict:
    """
    Main entry: detect language, translate if needed, return structured result.
    """
    lang_code, lang_name = detect_language(text)
    was_translated = False
    translated_text = None

    if lang_code != "en":
        translated_text = translate_to_english(text, lang_code)
        was_translated = True

    return {
        "detected_language": lang_name,
        "language_code": lang_code,
        "translated_text": translated_text,
        "was_translated": was_translated,
        "analysis_text": translated_text if was_translated else text,
    }
