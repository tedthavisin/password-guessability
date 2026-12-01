# How Strong Is "Strong"? Password guessability visualizer

COMP 435 final project (Track 3: build and evaluate a small security artifact).
Team: Alex Miller, Ryan Pham, Ted Thavisin, Andre Rastrelly.

**The question:** do the strength meters on sign-up forms measure how hard a password is to *guess*?

**The short answer:** no. A typical meter scores length and character types (lowercase, uppercase, digits,
symbols). Real attackers try leaked passwords and predictable patterns first. `P@ssw0rd!` gets the meter's
top rating, but an attacker who knows the word "password" and common substitutions reaches it in about
3,300 guesses: instantly, for a stolen MD5 hash. This tool makes that gap visible, and checks its own
estimates against 32 million real passwords from the RockYou breach.

![Password view](docs/prototype-screenshot.png)

---

## Contents

1. [Quick start](#quick-start)
2. [A tour of the page](#a-tour-of-the-page)
3. [How the estimate works](#how-the-estimate-works)
4. [Does it work? How we tested it](#does-it-work-how-we-tested-it)
5. [Project layout](#project-layout)
6. [Common tasks](#common-tasks)
7. [Glossary](#glossary)
8. [Assumptions and known limits](#assumptions-and-known-limits)
9. [Sources](#sources)

---

## Quick start

No install needed: the page is plain HTML and JavaScript with no dependencies, and the data it needs is
already in the repo.

```bash
cd prototype
python3 -m http.server 8000
```

Then open <http://localhost:8000>. Opening `prototype/index.html` directly also works, except for the
opt-in breach check, which some browsers only allow on `localhost` or https.

Everything runs in the browser. Nothing you type leaves your machine unless you press **Check breaches**
(see [k-anonymity](#glossary)).

---

## A tour of the page

The page has four tabs. Each has its own address, so you can link to one (for example `#evidence`).

### Password
Type a password, or click one of the examples.

- **Realistic estimate vs. conventional meter**, side by side. A yellow warning appears when the meter says
  "Good" or "Strong" but the password falls within a day.
- **Four readouts:** brute-force time, realistic guess count, whether the password is in our leaked list
  (and its rank there), and an opt-in Have I Been Pwned check.
- **Time to crack, per attack model:** one bar for each of the three attackers, plus the overall result,
  which is always the fastest of the three.
- **How the rule-based attacker builds it:** the password split into the pieces the attacker would guess,
  with the cost of each piece. For `P@ssw0rd!`: the word "password" with leetspeak and a capital (50 guesses),
  times "!" (33), times 2 possible orders = 3,300.
- **What would actually make it stronger:** common edits applied to *your* password and re-scored. It shows
  that adding "!", a "1" or the year changes the meter but barely changes the guess count, while a random
  word or random characters in the middle help a lot. **Compare** on any row opens the Compare tab.

The **threat model** controls (shared by the first, second and last tabs) decide how guesses turn into time:

| Control | What it changes |
| --- | --- |
| Where the attacker guesses | Online (against a login form, slow) or offline (against a stolen database of hashes, fast) |
| Hash speed | How fast one GPU can test guesses for this hashing algorithm, from MD5 (fast) to scrypt (slow) |
| Salt | Unsalted: one guess tests every account at once. Salted: each account is attacked separately |
| Accounts in the stolen dump | With salt, the attacker's speed is split across this many accounts |
| Attacker hardware | 1 GPU, an 8-GPU rig, or 1,000 rented GPUs |

### Compare
Two passwords under the same threat model, with a one-line verdict: which needs more guesses, by how much,
and whether the conventional meter agrees. Try `P@ssw0rd!` against `correcthorsebatterystaple`.

### Evidence
The test of the tool. Each estimator (ours and the meter) is compared with how often real people chose
each password in the RockYou breach. See [Does it work?](#does-it-work-how-we-tested-it).

### Breach dump
10,000 real RockYou accounts, and the share an attacker would crack over time under the threat model you
pick, compared with a reference (unsalted MD5, or salted bcrypt). The crack times come from our own
estimates, so this is a **projection of the model**, not evidence for it. It is useful for seeing what
salting and slow hashes buy a whole user base.

---

## How the estimate works

The core idea: **a password's strength is how many guesses a realistic attacker needs before reaching it**
(its *guess number*). An attacker tries the likeliest guesses first, so a password that follows a common
pattern is reached early no matter how complex it looks.

We model three attackers and report the one that gets there first:

1. **Brute force:** tries every string over the password's character types, shortest first. This is the
   worst case for the attacker; it only wins for truly random passwords.
2. **Dictionary:** tries the 100,000 most common leaked passwords (the xato.net list), most common first.
   A password's guess number is its rank in the list.
3. **Rule-based** (the interesting one): splits the password into pieces and charges each piece what it
   costs to guess, then multiplies. The pieces it knows:
   - words, first names and Spanish words (cost = the word's rank in its list), with capitalization,
     leetspeak (`@` for `a`), reversal and text-speak (`iluv`, `4eva`) costing extra;
   - years, dates, digit runs, sequences (`abc`, `4321`), repeats (`aaaa`) and keyboard walks (`qwerty`);
   - lead-ins that start many passwords (`ilove`, `my`, `teamo`);
   - anything left over is guessed by brute force.

   It picks the cheapest way to split the password (a minimum-cost segmentation, the approach used by the
   PCFG password cracker and Dropbox's zxcvbn meter). Because the attacker doesn't know the order of the
   pieces, it multiplies by k! for k pieces.

The **threat model** then turns guesses into time: `time = guesses ÷ (guesses per second)`. Offline speeds
come from published hashcat benchmarks for an RTX 4090. With unsalted hashes, any password already in a
public list counts as cracked instantly, because the attacker can look it up in a precomputed table.

The **conventional meter** we compare against gives one point each for: length ≥ 8, length ≥ 12, mixed case,
a digit, a symbol. That is typical of sign-up forms.

All of this lives in [`prototype/estimator.js`](prototype/estimator.js), which runs in the browser and in Node.

---

## Does it work? How we tested it

A tool like this is only useful if its estimates are right, so we tested them against real choices people made.

**Ground truth:** RockYou leaked 32.6 million plaintext passwords in 2009, with a count of how many accounts
used each one. A password many people chose is one an attacker guesses early, so its popularity rank is a
fair stand-in for its guess number.

**Measure:** Spearman rank correlation (ρ) between each estimator's score and the RockYou rank. ρ = 1 means
the estimator orders passwords exactly as popularity does; 0 means no relation.

**Two samples, to keep ourselves honest:**
- The **tuning sample** (1,451 passwords) is the one we read password by password to find where the
  rule-based model goes wrong. That led us to add first names, Spanish words, text-speak and lead-ins.
- The **held-out sample** (1,802 different passwords) was never looked at one by one, and is what we report.
  (We checked its overall score once part-way through, before the lead-ins were added.)

**Results on the held-out sample:**

| Passwords | How many | Our ρ | Meter ρ | Our ρ at the checkpoint |
| --- | --- | --- | --- | --- |
| All | 1,802 | **0.75** | 0.39 | 0.73 |
| Also in our leaked-password list | 820 | **0.63** | 0.26 | 0.59 |
| Not in our list | 982 | **0.34** | 0.22 | 0.27 |

**How to read this:**
- Overall, our estimate tracks real-world popularity far better than the meter.
- Most of that lead comes from knowing which passwords have leaked before. Our list comes from a different
  collection than RockYou, but 46% of the sample appears in both.
- On passwords *not* in our list, our lead is smaller: 0.12, with a 95% bootstrap interval of 0.03 to 0.21.
  Small, but above zero. At the project checkpoint it was 0.27 vs. 0.22.

![Evidence view](docs/evidence-screenshot.png)

---

## Project layout

```
prototype/                 the web page (open index.html)
  index.html               layout and styles
  app.js                   the four tabs: rendering and interaction
  estimator.js             the three attack models, threat-model speeds, formatting (browser + Node)
  charts.js                small SVG line and scatter charts, no libraries
  wordlists.js             GENERATED: leaked passwords, English words, first names, Spanish words
  evaldata.js              GENERATED: RockYou samples and correlations for Evidence and Breach dump
scripts/
  fetch_data.sh            downloads the raw lists and RockYou into data/raw/ (about 60 MB)
  build_wordlists.py       data/raw/ lists -> prototype/wordlists.js
  build_eval_data.js       RockYou + estimator -> prototype/evaldata.js
  score_samples.js         scores passwords from the command line (Markdown table)
  check_scores.js          shows which example passwords' scores changed since a saved snapshot
data/
  raw/                     downloads (not committed, except the two original word lists)
  eval_baseline.json       the checkpoint model's correlations, for the before/after column
  score_snapshot.json      the checkpoint model's scores for the report's example passwords
docs/                      screenshots
```

How the pieces connect:

```
scripts/fetch_data.sh -> data/raw/
    word lists -> scripts/build_wordlists.py -> prototype/wordlists.js --+
    RockYou    -> scripts/build_eval_data.js -> prototype/evaldata.js  --+--> prototype/index.html
                  (scores every sample with estimator.js)                     loads them with estimator.js,
                                                                              charts.js and app.js
```

The two generated files are committed, so the page works straight after cloning. Never edit them by hand;
rebuild them instead.

---

## Common tasks

Requirements for the scripts: Node 18+ and Python 3.9+. The page itself needs only a browser.

**Score passwords from the terminal**

```bash
node scripts/score_samples.js                  # built-in sample set
node scripts/score_samples.js 'Hunter2!' 'abc' # your own
```

**Rebuild the data** (after changing a word list or the estimator)

```bash
bash scripts/fetch_data.sh               # once: downloads into data/raw/
python3 -I scripts/build_wordlists.py    # writes prototype/wordlists.js
node scripts/build_eval_data.js          # writes prototype/evaldata.js (about 10 seconds)
```

Both builds use fixed random seeds, so rebuilding from the same inputs gives byte-identical files.

**After changing the model**, check what moved:

```bash
node scripts/check_scores.js             # example passwords whose scores changed since the checkpoint
node scripts/build_eval_data.js          # prints the new correlations for both samples
```

**Add a word list:** download it in `scripts/fetch_data.sh`, add it to `SOURCES` and `main()` in
`scripts/build_wordlists.py`, then add one line to `init()` in `prototype/estimator.js` so its words are
offered to the rule-based attacker.

**Add a suggested edit** (the "What would actually make it stronger" table): add an entry to `EDITS` in
`prototype/app.js`. Each entry has a label and a function that turns the password into the edited one.

**Rules of thumb**
- Don't hand-edit `wordlists.js` or `evaldata.js`.
- Don't re-create `data/eval_baseline.json` (`--save-baseline`) unless you mean to move the "before"
  point. It records the model as it was at the checkpoint.
- When improving the model, look at the tuning sample, not the held-out one
  (`node scripts/build_eval_data.js --tune-out=tune.json` writes the tuning sample's passwords).
  Otherwise the reported numbers stop being a fair test.

---

## Glossary

| Term | Meaning |
| --- | --- |
| Guess number | How many guesses an attacker makes before reaching a password. Our measure of strength. |
| Hash | The scrambled form a site stores instead of your password. Attackers who steal hashes guess offline by hashing candidates and comparing. |
| Hash rate | Guesses per second an attacker can test. MD5: about 164 billion/s on one GPU. bcrypt cost 10: about 5,750/s. |
| Salt | A random value stored with each hash so identical passwords hash differently. Forces the attacker to attack accounts one at a time and defeats precomputed lookup tables. |
| Online vs. offline | Online: guessing through a login form (slow, often rate-limited). Offline: guessing against stolen hashes (as fast as the hardware allows). |
| Leetspeak | Swapping letters for look-alike symbols: `p@ssw0rd`. Attackers try this automatically. |
| Lead-in | A common start of a password, such as `ilove` in `ilovejosh`. |
| k! ordering factor | With k pieces, the attacker also has to guess their order: k! possibilities. |
| Spearman ρ | How well two rankings agree, from -1 to 1. |
| Held-out sample | Test data kept apart while the model was being improved, so the reported numbers are a fair test. |
| Bootstrap interval | A range for a result, found by re-computing it on many random resamples of the data. |
| k-anonymity (breach check) | The page sends only the first 5 characters of the password's SHA-1 hash to Have I Been Pwned and checks the matching list locally, so the service never learns the password. |

---

## Assumptions and known limits

- Offline speeds: one RTX 4090, hashcat v6.2.6 benchmark. PBKDF2 and bcrypt are scaled linearly from the
  benchmarked iteration count to 600,000 iterations and cost 10/12.
- Online speeds: 100 guesses/hour (rate-limited) and 10 guesses/second (no limit), as in zxcvbn.
- Salted mass attack: each guess costs one hash per account in the dump. Unsalted: one hash tests all accounts,
  and anything already in the public list counts as an instant lookup-table hit.
- The rule-based estimate is an upper bound for the attacks we model, not a guarantee of safety. Read it as a
  ranking rather than an exact count.
- Each word costs its rank in its list. Names beyond the ranked census part cost the size of the names list.
  The text-speak table and the lead-in list are hand-written.
- Verdicts: instantly / under an hour / within a day / within a month / within a year / resists for years
  (1 to 100 years) / out of practical reach.
- Our advantage over the meter comes mostly from the leaked-password list. Outside it, the lead is real but modest.
- Still missed: words from languages other than English and Spanish (Romanian, Dutch, Tagalog), and whole
  phrases or titles (`sexandthecity`, `praisethelord`), which would need phrase lists.
- The evidence only covers passwords used at least twice, so it says nothing about how well the tool rates
  unique, strong passwords. Checking that would need a real cracker (for example hashcat with a standard
  rule set) run against passwords used once; we have not done that.
- RockYou (2009) predates composition rules, so it has few `P@ssw0rd!`-style passwords. The meter's blind spot
  shows more in the Password and Compare tabs than in the RockYou data.
- The password fields accept up to 128 characters, and suggestions are skipped above 64, to keep typing responsive.

---

## Sources

- Leaked passwords: [xato.net 10-million-password list, top 100,000](https://github.com/danielmiessler/SecLists/blob/master/Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt) (SecLists)
- English words: [google-10000-english, 20k list](https://github.com/first20hours/google-10000-english)
- First names: [US census 1990 lists, from zxcvbn](https://github.com/dropbox/zxcvbn/tree/master/data), plus [SecLists names](https://github.com/danielmiessler/SecLists/blob/master/Usernames/Names/names.txt)
- Spanish words: [FrequencyWords, OpenSubtitles 2018](https://github.com/hermitdave/FrequencyWords/tree/master/content/2018/es)
- Ground truth: [RockYou with usage counts](https://github.com/danielmiessler/SecLists/tree/master/Passwords/Leaked-Databases) (SecLists)
- Offline speeds: [hashcat v6.2.6 RTX 4090 benchmark](https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd)
- Rule model: Weir et al., "Password Cracking Using Probabilistic Context-Free Grammars," IEEE S&P 2009;
  Wheeler, "zxcvbn: Low-Budget Password Strength Estimation," USENIX Security 2016.
