# How Strong Is "Strong"? Password guessability visualizer

COMP 435 final project (Track 3). Team: Alex Miller, Ryan Pham, Ted Thavisin, Andre Rastrelly.

The tool estimates how many guesses three attacker models need to reach a password: brute force, a
leaked-password dictionary, and a rule-based attack (dictionary words + capitalization, leetspeak, reversal,
digits, years, dates, sequences, keyboard walks). The verdict is the weakest of the three. Threat-model
toggles change the attacker: offline vs. online, hash algorithm, salted vs. unsalted, size of the stolen
dump, and attacker hardware.

It has four views (tabs; each has its own URL hash, e.g. `index.html#dump`):

| View | What it shows |
| --- | --- |
| **Password** | One password: four readouts, a bar per attack model, the rule-based breakdown, and a conventional composition-rule meter for contrast. Opt-in Have I Been Pwned check (k-anonymity). |
| **Compare** | Two passwords side by side under the same threat model, with a one-line verdict on which needs more guesses and whether the conventional meter agrees. |
| **Breach dump** | 10,000 real RockYou accounts: share cracked over time under the chosen threat model vs. a reference (unsalted MD5, or salted bcrypt), and what the conventional meter said about the accounts cracked within a day. |
| **Evidence** | Each estimator against real-world popularity: Spearman rank correlation with RockYou rank, split by whether the password is in our leaked list, and a scatter plot per estimator. |

## Run it

```bash
cd prototype
python3 -m http.server 8000   # then open http://localhost:8000
```

Opening `prototype/index.html` directly also works. The opt-in breach check needs `localhost` or https
in some browsers, because it uses the Web Crypto API.

## Rebuild the data

```bash
bash scripts/fetch_data.sh                    # downloads into data/raw/ (about 60 MB)
python3 -I scripts/build_wordlists.py         # writes prototype/wordlists.js
node scripts/build_eval_data.js               # writes prototype/evaldata.js (fixed seed, reproducible)
```

## Score passwords from the command line

```bash
node scripts/score_samples.js                  # built-in sample set, Markdown table
node scripts/score_samples.js 'Hunter2!' 'abc' # your own
```

## Files

| Path | What it is |
| --- | --- |
| `prototype/index.html` | Page layout and styles |
| `prototype/app.js` | UI for the four views |
| `prototype/estimator.js` | The three attack models, threat-model rates, formatting (browser + Node) |
| `prototype/charts.js` | Small dependency-free SVG charts (line, scatter, segmented bar) |
| `prototype/wordlists.js` | Generated: top-100k leaked passwords (xato.net) + 20k English words |
| `prototype/evaldata.js` | Generated: RockYou samples for the Breach dump and Evidence views |
| `scripts/` | Data download, builds, sample scoring |

## Assumptions and known limits

- Offline speeds: one RTX 4090, hashcat v6.2.6 benchmark
  (<https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd>). PBKDF2 and bcrypt are scaled
  linearly from the benchmarked iteration count to 600,000 iterations and cost 10/12.
- Online speeds: 100 guesses/hour (rate-limited) and 10 guesses/second (no limit), as in zxcvbn.
- Salted + mass attack: each guess costs one hash per account in the dump. Unsalted: one hash tests all
  accounts, and anything already in the public list is treated as an instant lookup-table hit.
- The rule-based model is a minimum-cost segmentation (PCFG / zxcvbn style), with a k! factor for the order
  of pieces. It estimates an upper bound on guesses for these specific attacks, not a guarantee of safety.
- Ground truth is RockYou popularity rank. Our dictionary comes from a different collection (xato.net), but
  about half of the evidence sample appears in both, and that overlap drives most of our correlation advantage.
  On passwords outside our list, the two estimators are about even.
- RockYou (2009) predates composition rules, so it has few "P@ssw0rd!"-style passwords; the conventional
  meter's blind spot shows more in the Password and Compare views than in the RockYou data.
