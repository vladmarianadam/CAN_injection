# `docs/thesis/` — Sub-Project B Artefacts

Folder dedicat părții de "research / metodologie / teză" a proiectului. Documentele de aici sunt independente de codul din repo (orice modificare aici nu schimbă cum rulează testbed-ul).

## Conținut

| Fișier | Scop |
|---|---|
| [`state_of_the_art.md`](state_of_the_art.md) | Literature review, taxonomia atacurilor, cele 3 familii de IDS, dataset-uri publice, metrici de evaluare, comparație cu lucrarea de față. Are 30+ referințe inline cu link-uri către papers / GitHub repos. |
| [`methodology_validation.md`](methodology_validation.md) | Validează fiecare decizie metodologică din teză împotriva literaturii. Ce e standard, ce e deviație, de ce. |
| [`thesis_structure.md`](thesis_structure.md) | Draft structură pe capitole, mapare a ce există deja în repo către fiecare capitol, ordine de scriere sugerată, estimare lungime. |
| [`inventory.md`](inventory.md) | Inventar complet al codului, testelor, modelelor, benchmark-urilor, documentației existente. Răspunde la "ce avem". |
| `README.md` | acest document |

## Cum se leagă cu `docs/superpowers/`

- `docs/superpowers/specs/` și `docs/superpowers/plans/` conțin spec-urile și planurile **sub-proiectului A** (fix sistem + rapoarte) executat în sprintul anterior.
- `docs/thesis/` conține materialele **sub-proiectului B** (validare metodologică + draft teză), tot text/markdown, fără cod.

Cele două sunt complementare. Sub-A produce rezultatele experimentale; Sub-B le încadrează în literatura existentă și le organizează pentru capitolele tezei.

## Limba

Documentele de cercetare (`state_of_the_art.md`, `methodology_validation.md`) sunt scrise în engleză pentru că:
1. Toate referințele sunt în engleză și inserarea lor în text englezesc curge mai natural.
2. Stilul academic CS internațional e cel mai des în engleză.
3. Traducerea românească e ușoară dacă universitatea o cere — terminologia tehnică este aceeași.

Documentele practice (`thesis_structure.md`, `inventory.md`) au mix engleză + română pentru că sunt mai aproape de notele personale și de comunicarea cu îndrumătorul.

Dacă teza trebuie redactată integral în română, terminologia cheie din `state_of_the_art.md` se traduce simplu:
- intrusion detection / prevention system → sistem de detecție / prevenire a intruziunilor
- machine learning → învățare automată
- autoencoder → autocodor (uneori "autoencoder" e păstrat)
- false positive rate → rată de fals pozitive
- recall / precision → recall / precizie (de obicei se păstrează în engleză)

## Pași următori sugerați

1. **Citește `inventory.md`** — îți dă imaginea de ansamblu a ce există deja.
2. **Citește `thesis_structure.md`** — ai ordinea recomandată de scriere și ce material există per fiecare capitol.
3. **Adu `state_of_the_art.md` la discuția cu îndrumătorul** — e cea mai concretă piesă de "ancorare cu literatura". Dacă vrea citări suplimentare sau papers din alte direcții (ex: securitate AUTOSAR, V2X), aceasta este conversația de avut acum.
4. **Începe să scrii capitolul 5 (Rezultate)** — cifrele și graficele sunt deja gata, e cel mai ușor capitol de început.

## Note despre referințe

Toate URL-urile din `state_of_the_art.md` au fost verificate la momentul scrierii (mai 2026). Pentru o bibliografie BibTeX:
- Articole IEEE Xplore au DOI / cite-export buttons direct pe pagina lor.
- Springer Nature link-uri au "Cite this article" cu BibTeX.
- arXiv: `https://arxiv.org/bibtex/<id>` returnează BibTeX direct.
- MDPI: butonul "Export citation" pe pagina articolului.
- ACM CSUR: "Export Citations" pe pagina articolului.

Pentru a obține BibTeX-ul pentru toată bibliografia într-un singur fișier, scriptul `analysis/scripts/` ar putea fi extins cu un mic crawler (nu e prioritate acum).
