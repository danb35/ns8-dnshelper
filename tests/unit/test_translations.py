"""The UI translations agree with the English strings.

Every locale but Basque (eu, still the template's) has every English key and
no other; in every locale, a string has the same {placeholders} and the same
number of plural forms (|) as the English one.
"""
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
I18N = os.path.abspath(os.path.join(HERE, '..', '..', 'ui', 'public', 'i18n'))
INCOMPLETE = {'eu'}


def flat(d, prefix=''):
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            out.update(flat(v, prefix + k + '.'))
        else:
            out[prefix + k] = v
    return out


def load(lang):
    with open(os.path.join(I18N, lang, 'translation.json'), encoding='utf-8') as f:
        return flat(json.load(f))


def placeholders(s):
    return sorted(set(re.findall(r'\{(\w+)\}', s)))


class TranslationTests(unittest.TestCase):
    def setUp(self):
        self.en = load('en')
        self.langs = sorted(d for d in os.listdir(I18N) if d != 'en'
                            and os.path.isfile(os.path.join(I18N, d, 'translation.json')))

    def test_complete_locales_have_the_english_keys(self):
        for lang in self.langs:
            if lang in INCOMPLETE:
                continue
            with self.subTest(lang=lang):
                keys = set(load(lang))
                self.assertEqual(sorted(set(self.en) - keys), [], 'missing')
                self.assertEqual(sorted(keys - set(self.en)), [], 'not in English')

    def test_placeholders_and_plural_forms_match(self):
        for lang in self.langs:
            for key, text in load(lang).items():
                if key not in self.en:
                    continue
                with self.subTest(lang=lang, key=key):
                    self.assertEqual(placeholders(text), placeholders(self.en[key]))
                    self.assertEqual(text.count('|'), self.en[key].count('|'))


if __name__ == '__main__':
    unittest.main()
