# Third-party data

`toxicity-terms-en.txt` is the English list from "List of Dirty, Naughty, Obscene, and Otherwise Bad Words" (https://github.com/LDNOOBW/List-of-Dirty-Naughty-Obscene-and-Otherwise-Bad-Words), © its contributors, used unchanged under the Creative Commons Attribution 4.0 International licence (https://creativecommons.org/licenses/by/4.0/). Downloaded December 16, 2026.

The toxicity validator (`src/validation/matching.py`) matches these terms as whole words, plus a few insult and threat patterns of our own.
