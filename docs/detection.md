# How detection works, and how well

## The path of a log line

1. **Parse.** `parsers.py` reads nginx and Apache access logs (common and combined format), Caddy's JSON logs and OpenSSH messages.
2. **Decode.** `normalize.py` undoes the tricks used to hide a payload: URL encoding applied several times, HTML entities, unusual Unicode, SQL comments, mixed case. Every rule then sees one plain form.
3. **Look at the request.** About 30 rules in `rules.py` match known attack text. A small statistical model looks at requests that no rule matched.
4. **Look at the behaviour.** `detector.py` counts what each address does over time: floods, page guessing, password guessing.
5. **Group.** Findings from one address, of one kind, on one server become one incident until that address is quiet for 30 minutes. A thousand log lines become one row to read.
6. **Explain.** `explain.py` fills in templates with facts from the incident. A language model is not used here on purpose: attackers write the log lines, so they could write instructions to it as well.

All timing uses the time in the log, so an old file gives the same result as live traffic.

## Limits for behaviour

The limits are judgement calls. They were compared with the 10,000 requests from 1,753 addresses in the real website log below.

| Behaviour | Limit | Why |
|---|---|---|
| Flood | 300 requests in 10 s | The busiest address in the real log made 26 requests in 10 s. |
| Page guessing | 20 different missing pages in 5 min, and more misses than hits | The most in the real log was 10. The second condition protects a visitor on a site with many broken links. |
| Login page guessing | 10 attempts in 5 min | A person who forgot a password rarely tries ten times in five minutes. |
| SSH guessing | 5 failures in 10 min | OpenSSH drops a connection after 6 failures by default, so this is about one connection. |
| Slow SSH guessing | 20 failures in 24 h | Catches bots that wait between attempts to stay under the short limit. |

An address that has logged in over SSH before is never blocked automatically, because it is probably the owner mistyping.

## The model

Logistic regression over groups of 1 to 4 characters, trained on 16,021 attack and 13,521 harmless values. It was chosen over a larger model for two reasons.

- **It can be explained exactly.** The score is a sum, so the dashboard can show how much each character added. For a linear model with independent inputs this equals the SHAP value.
- **It is light.** It is a JSON file of about 150 KB, needs no machine learning library on the server, and loading it can't run code.

A model hit alone is shown as a hint with severity 30 to 35. It never blocks anyone automatically.

### Results

`python -m ml.train` produces every number in this section and writes them to `backend/ml/results.json`. The threshold is chosen for at most 1 false alarm in 1,000 on validation data, and is never below 0.95.

The main test trains on one dataset and tests on **another one, collected by other people**. "Both" means a rule or the model found it.

| Test | Attacks | Rules | Model | Both | False alarms (model) |
|---|---:|---:|---:|---:|---:|
| Train on HttpParams, test on FWAF | 37,656 | 80.8% | 35.2% | **81.5%** | 1 of 817 |
| Train on FWAF, test on HttpParams | 11,728 | 97.1% | 86.3% | **99.9%** | 14 of 12,384 |
| CSIC 2010, never trained on | 7,047 | 21.0% | 19.0% | **25.4%** | 0 of 4,589 |

What these say:

- **Rules do most of the work.** The model finds 95% of what the rules missed in one test, and only 4% in the other. It helps, but it could not replace them.
- **A random split would look better.** The same model gets 89.7% alone with 0 false alarms when one mixed pile is split at random, because the pile is full of near copies. That number is recorded too, but it says little about new attacks.
- **CSIC 2010 is mostly missed.** Many of its "anomalous" requests are ordinary values in the wrong field, such as letters in a phone number. Only the site itself knows that is wrong.
- **The rule numbers are optimistic.** The rules were improved while looking at misses in HttpParams and FWAF. The model column is the cleaner test.

False alarms on ordinary traffic:

| Data | Size | Result |
|---|---:|---|
| Real website log (Elastic, May 2015) | 10,000 lines | 36 incidents. 34 are correct: visits to `wp-login.php` and similar pages. 1 is a spam bot wrongly labelled as command injection. 1 is a crawler with broken links, flagged by the model. |
| nginx log (Elastic) | 51,462 lines | 0 incidents |
| English news text used as search terms, not trained on | 6,058 | 0 flagged by the model, 0 by the rules |

The website log and the news text were both used to find and fix mistakes, so they are not untouched tests either.

On the SSH log from [Loghub](https://github.com/logpai/loghub) (2,000 lines), the detector reports 12 incidents. The largest, 286 failures from one address, equals a manual count with `grep`.

One core reads 18,000 to 29,000 web log lines per second, measured on a small cloud machine.

The [attack lab](../lab/README.md) covers the whole system, with real tools and a real firewall.

### What went wrong first

The first models had excellent scores and were useless. Each of these was found by running the model on the real website log, not from its test score.

1. **"/scripts/ means attack."** The scanner behind the FWAF dataset probed that folder, so the model learned the folder. It flagged 64 of 10,000 real requests, 63 of them for this. Paths were removed from its input.
2. **"?page= means attack."** The harmless examples had no query string at all. It flagged 87 requests. Parameter names were removed as well.
3. **Short values.** Apache's own sorting links (`?C=M;O=A`) looked odd. It flagged 84 requests. Values under 8 characters are now ignored, because no useful payload is that short.
4. **Apostrophes.** In the lab, 27 visitor requests were flagged, such as a search for "what's new?". No harmless training example had an apostrophe. English news text was added to training.

## What it can't see

- **Attacks in a POST body.** Access logs don't contain it. This includes many login and form attacks. A web application firewall is the right tool for that.
- **Network floods.** SYN and UDP floods never reach the web server's log. The hosting company or a service such as Cloudflare has to handle them.
- **Guessing spread over many addresses.** Counts are kept for each address, so a botnet that tries one password from each address stays below the limits.
- **Whether an attack worked.** A log shows that a page loaded, not what was in it. The dashboard says so. The exceptions are SSH logins and secret files that were really served.
- **The visitor behind a proxy.** If the site is behind Cloudflare or a load balancer, set up `real_ip` in nginx (or `mod_remoteip` in Apache) so the log has the visitor's address. ThreatMapX refuses to block Cloudflare's own addresses.
- **Exact places.** The map is accurate to the country, and an attacker may be using someone else's machine there.

## Data

| Data | Licence or terms | Used for |
|---|---|---|
| [HttpParamsDataset](https://github.com/Morzeux/HttpParamsDataset) | MIT | training, testing |
| [FWAF](https://github.com/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall) | none stated, so not copied here | training, testing |
| [AG News](https://github.com/mhjabreel/CharCnn_Keras), test part | research use | harmless text for training, testing |
| HTTP CSIC 2010, Spanish National Research Council | research use | testing only |
| [Elastic example logs](https://github.com/elastic/examples) | Apache-2.0 | testing, sample data |
| [Loghub OpenSSH](https://github.com/logpai/loghub) | research use, citation below | testing, sample data |

The files are downloaded when needed and checked against a SHA-256. They are not in this repository.

Loghub: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics.* ISSRE, 2023.
