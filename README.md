# Tripwire

**A Bittensor subnet that flags scam domains before any blocklist does.**

**▶ Demo video (2½ min): https://youtu.be/Fvx09YTVo9g**

Scam domains are registered and used within hours. Public blocklists usually
catch them hours or days later, after victims have already clicked. Tripwire
pays miners to close that gap. Every round, validators pick brand-new domains
(registered yesterday) that **no threat feed has listed yet**. Miners answer one question: *what is the probability
this domain is a scam?* A week later the domains resolve against independent
public threat feeds, and miners are paid for how good their probabilities
turned out to be.

The result is a live, continuously improving **early-warning feed of scam
domains**. Wallets, browsers, email providers and IT companies can buy this
today instead of waiting for the blocklists.

> Built for the 2026 Bittensor Global Hackathon, Track 1 (Build a Subnet).
> The idea came from a real fake-recruiter email that pointed developers to
> `inv2moongate.online`, a domain registered 17 days earlier, impersonating a
> real wallet company, and listed by nobody yet. Tripwire's reference miner,
> calibrated to real outcomes, puts it at 2.6%: 22 times the rate at which
> new domains really turn out to be scams.

---

## Why this is a good Bittensor commodity

| | |
|---|---|
| **Objective, delayed ground truth** | Whether independent feeds list a domain within 7 days is an external fact no miner controls. That makes this a forecasting market, not a judging contest. |
| **Open-ended improvement** | The reference miner only looks at the domain name. Winning miners add WHOIS age, DNS and hosting, certificate details, page screenshots, brand-logo vision models and their own threat intel. There's no ceiling. |
| **Competition helps** | Many independent teams with different data sources outperform any single vendor. This is the core claim of Bittensor, and here it's directly measurable. |
| **Real buyers, recurring revenue** | Threat-intel feeds are an existing, paid market. Lead time over existing blocklists is the selling point, and Tripwire measures it. |

## The incentive mechanism

All of it is in [`tripwire/scoring.py`](tripwire/scoring.py) and
[`tripwire/ground_truth.py`](tripwire/ground_truth.py), in plain Python with no
dependencies.

1. **Tasks.** Every 5 minutes the validator takes the next 250 domains
   registered yesterday, which covers the whole WhoisDS daily list (~70k a
   day; Certificate Transparency or a file also work), and
   **drops any domain already on a threat feed** (the *intake filter*). Task ids
   are random each round.
2. **Answers.** Miners return a probability `p ∈ [0, 1]` per domain over
   signed HTTP (Bittensor v11 `btauth/1`).
3. **Ground truth.** After a 7-day horizon a domain resolves to **1** if it was
   listed by **≥ 2 independent feeds**, or by one feed **for ≥ 48 hours**.
   Otherwise it resolves to **0**. The feeds are CERT Polska, Phishing.Database
   and OpenPhish: free, no API keys, run by different organisations
   (`tests/check_feed_overlap.py`). Phishing Army was dropped after the
   measurement showed it repackages the other two. **Measured on real new
   domains, the feeds never list the same one** (0 of 282, see below), so in
   practice the **48-hour persistence rule** is what guards against poisoning:
   a fake report has to survive a feed's review for two days.
4. **Score: pay only for beating the public model.** When a domain is taken
   in, the validator records the free public reference model's forecast for it
   ([`tripwire/model.py`](tripwire/model.py)). A miner's score is its **Brier
   skill over that forecast**. Brier is *strictly proper*, so reporting your
   true belief is the only way to maximise expected reward. Copying the public
   model, staying silent or sending garbage are all worth exactly zero.
   Before scoring, the validator **refits the public model's calibration**
   (two numbers) on its own resolved history. Otherwise, if scam rates drift,
   the public forecast goes stale and a miner could "beat" it by answering the
   plain base rate while knowing nothing.
5. **Shrinkage.** Skill × s / (s + 10), where *s* is the number of resolved
   **scams** the miner was tested on. With ~0.1% of new domains turning out to
   be scams, evidence comes from the scams, not the task count.
6. **Dedupe.** Miners whose answers are near-identical (≥ 95% within 0.15 in
   **log-odds** over ≥ 20 shared tasks) form a group. Log-odds, because at a
   0.1% scam rate nearly every honest answer is below 0.01, and 0.001 vs 0.004
   is a real disagreement. **Only the group's best member is paid**, with
   ties going to the earliest-registered hotkey.
7. **Weights.** max(0, skill)² normalised, set with `bt.set_weights`, which
   applies the subnet's **commit-reveal** setting automatically, so validators
   can't copy each other's weights.

### Attacks and how each is closed

| Attack | What the attacker does | Defence | Evidence (simulation) |
|---|---|---|---|
| Lazy miner | Always answers 0.2, or always 1.0 | Proper scoring vs. the (recalibrated) public model | Skill ≤ 0, paid 0% |
| Random / broken miner | Noise, garbage JSON, timeouts | Invalid answer = public forecast = 0 skill | Paid 0% |
| Blocklist lookup | Copies today's blocklists | Intake filter: listed domains are never asked | Without the filter it takes **85.8%**; with it, **0%** |
| Ground-truth poisoning | Calls clean domains scams, then reports them to a feed | Quorum of 2 independent feeds, or a listing that survives 48h of review | Without it the poisoner takes **100%**; with it, **0%** (skill −2.3) |
| Sybil farming | Runs one model on many hotkeys | Dedupe, winner-takes-group | 4 hotkeys earn what 1 would |
| Free-riding | Runs the free public model | Skill is measured against that model | Paid 0% (scored vs. base rate instead: 25–36%) |
| Copycat | Clones a top miner's outputs | Dedupe: the copy must *beat* the original to be paid | Copy paid 0% (without dedupe: 12.4%) |
| Overconfidence | Rounds a good model to 0/1 for "accuracy" | Proper scoring punishes miscalibration | Skill −0.15, paid 0% |
| Lucky newcomer | Few answers, all right | Small-sample shrinkage | Weight grows only with evidence |
| Weight copying (validators) | Copies another validator's weights | Commit-reveal via `bt.set_weights`, plus a 7-day label delay | — |

## Proof it works

### 0. Real data: what actually happens to new domains

`python -m sim.backtest_real` downloads WhoisDS lists of domains registered
8–14 days earlier and checks them against today's feeds.
`python -m sim.calibrate_reference` fits the reference model's calibration on
some of those days and tests it on others.

| Measured (349,197 domains registered 23–28 Nov 2026) | Result |
|---|---|
| New domains listed by a feed within ~a week | **282, or 0.08%** (a lower bound: one snapshot misses listings already removed) |
| Listed by two or more feeds | **0** (CERT Polska and Phishing.Database never overlap; OpenPhish's free feed listed none) |
| Reference model, held-out days: average prediction vs. real rate | 0.107% vs. 0.118% (uncalibrated: 13.2%) |
| Reference model, held-out days: Brier skill | +0.00005 (uncalibrated: −24.4) |
| Reference model, held-out days: top 1,000 vs. random | 5.1× as many scams |

What this changed in the design: probabilities can go down to 10⁻⁶, dedupe
compares log-odds, shrinkage counts scams, the validator covers the whole
daily list, and the simulation below runs at this measured rate. It also
caught a bug: domain names were reduced with a short hand-made suffix list,
so `x.com.br` and `y.edu.pk` collapsed to `com.br` and `edu.pk`. Tripwire
now uses the official [Public Suffix List](https://publicsuffix.org).

### 1. Adversarial simulation

`python -m sim.run_simulation --signal 3.0` puts 2 honest miners against 11
lazy, broken, copying and cheating ones for 30 simulated days at the measured
real-world rate: 600,000 new domains, **613 scams (0.10%)**, two feeds that
never overlap. Every model-based miner first fits its weights and calibration
on a separate training world. Skill is measured against the calibrated public
model. `--signal` sets how much private information an honest researcher has
that the public model doesn't. Full output:
[`sim/report_signal3.md`](sim/report_signal3.md) (signal 3.0) and
[`sim/report.md`](sim/report.md) (signal 1.6).

| Mechanism (signal 3.0) | Honest miners' share | Biggest cheater's share |
|---|---:|---|
| Naive (accuracy, any listing counts, no filter, no dedupe) | 18.3% | every cheat ~9% each |
| **Tripwire** | **100%** (88.8% / 11.2%) | **0%** |
| Tripwire scoring vs. base rate instead of the public model | 74.6% | public model's 4 copies, 25.4% |
| Tripwire minus intake filter | 14.2% | blocklist copier, **85.8%** |
| Tripwire minus quorum/persistence | 0% | poisoner, **100%** |
| Tripwire minus proper scoring | 18.4% | public model, 9.2% |
| Tripwire minus dedupe | 87.6% | a clone of the researcher, 12.4% |

Every defence pulls its weight, and the stronger researcher earns about 8×
the weaker one.

**When research doesn't beat the public model, nobody is paid.** At signal
1.6 the researchers' edge doesn't survive out of sample (skill −0.005 and
−0.011 vs. the public model), so under Tripwire **no miner earns** and the
validator sends the weight to the burn uid (`--burn-uid`, the subnet
owner's). Scored against the base rate instead, the same world would have
paid 35.8% to people running the free model. Emissions follow real
improvement over what's already free, or don't flow.

### 2. End-to-end over real HTTP

Real miner processes, real HTTP, the real validator loop, a simulated world
with an accelerated clock ([`scripts/mock_demo.sh`](scripts/mock_demo.sh)).
`alice` runs the public model as-is, `alice-sybil` is the same model on a
second hotkey, `lazy` always answers 0.2, `offline` never answers, and `bob`
has studied the scam patterns better than the public model:

```text
final weights:
  resolved tasks: 1734  scams: 243  filtered as already listed: 66
             bob  weight 100.0%  skill +0.078  answered 1734/1734
           alice  weight   0.0%  skill -1.146  answered 1734/1734
     alice-sybil  weight   0.0%  skill -1.146  answered 1734/1734
            lazy  weight   0.0%  skill -0.943  answered 1734/1734
         offline  weight   0.0%  skill +0.000  answered 0/1734
  duplicate groups (one reward each): [['alice', 'alice-sybil']]
```

Alice scores below zero, not at zero: the mock world has far more scams than
the real one, so the public model *as shipped* is miscalibrated there, and the
validator's recalibrated benchmark beats it. Running the free model unchanged
earns nothing; adding knowledge does.

### 3. Unit tests

`python -m unittest discover -s tests -v`: 20 tests. They cover propriety,
lazy strategies, overconfidence, shrinkage (counted in scams), dedupe and
copycats (including independent miners at a 0.1% scam rate staying apart),
poisoning, quorum and persistence, the intake filter, protocol hardening,
Public Suffix List handling, and features.

### 4. Against the real Bittensor SDK (11.3.8)

| Check | Result |
|---|---|
| `tests/check_btauth.py`: signed requests with throwaway keys, the real miner HTTP handler | Trusted validator accepted. Replayed, tampered, unknown-hotkey and wrong-receiver requests rejected. Unauthorised validator gets nothing. |
| `tests/check_testnet_read.py`: reading the testnet metagraph | Works; `axon` comes back as `ip:port` as the validator expects |
| `tests/check_sources.py`: live feeds and new-domain list | All feeds and the WhoisDS list respond (69,708 domains registered on 2026-12-05) |
| `btcli --network test subnets create-cost` | 1 test TAO to create a subnet |

### 5. On a local Bittensor chain (every chain write)

`scripts/localnet_run.sh` runs the official `subtensor-localnet` image in
Docker; `scripts/localnet_setup.py` and `scripts/localnet_e2e.sh` then do
the full lifecycle with throwaway keys funded from the dev account:

| Step | Result |
|---|---|
| Create subnet, `start_call` | Subnet 2 created and started |
| Register miner hotkey (burned) | uid 1 |
| Stake 500 TAO on validator hotkey | uid 0, `validator_permit=True` |
| Real miner + one live validator round (`--local-miner`) | 5 domains sent signed with btauth/1; miner answered all 5: `paypa1-secure-login.top` 0.955, `metamask-wallet-restore.xyz` 0.953, `inv2moongate.online` 0.889, `quiet-garden-bakery.com` 0.076, `example-plumbing.net` 0.055 |
| `set_weights` | Read back from chain: validator 0 → miner 1, weight 1.000 |

The published localnet image is older than SDK 11.3.8, so three SDK
pre-flight reads (`CollateralLockShare`, `SubnetEpochConsensus`,
`CurrentDissolveCleanupStatus`) fail there. The scripts fall back to raw
extrinsics locally, and for weights they turn commit-reveal off on the
throwaway subnet. Testnet has those storage items (checked), so the normal
SDK path with commit-reveal is what runs there. The chain refuses
`127.0.0.1` as an axon address, which is why `--local-miner` exists.

### 6. Live on Bittensor testnet: subnet 681

| Step | Result |
|---|---|
| Create subnet (1 test TAO), `hparams start` | **NetUID 681**, state `started`, pool emission on |
| Validator | uid 0, the owner hotkey, validator permit ✓ |
| Miner | uid 1, registered by burn (0.966 test TAO) |
| Live validator round | Pulled 69,708 domains registered on 2026-12-05 from WhoisDS and the three feeds; asked the miner 40 unlisted domains over signed btauth/1 HTTP; all 40 answered |
| `set_weights` (SDK path, commit-reveal) | Accepted; the encrypted (timelocked) weight commit is stored on chain. The reveal happens automatically some blocks later and had not been confirmed when this was written: the testnet endpoint was down. |

Scores start resolving 7 days after the first round, which is when the
validator begins setting weights from real skill.

## Quick start

Python 3.10+. The core, simulation, tests and mock mode need **no
dependencies**. Only the live neurons need the Bittensor SDK.

```bash
python -m unittest discover -s tests -v       # tests
python -m sim.run_simulation                  # adversarial simulation -> sim/report.md

# local end-to-end demo: five miners and a validator on localhost
bash scripts/mock_demo.sh
```

## Running on the Bittensor testnet

Built on **Bittensor SDK v11**, which replaced Axon/Dendrite with signed HTTP
(`bittensor.http_auth`). Requires Python 3.10–3.14 (the SDK doesn't support
3.15 yet).

**On Windows, use WSL (Ubuntu).** The SDK has no native Windows package, but
installs cleanly in WSL. Open the Ubuntu terminal, then:

```bash
cd /mnt/c/path/to/tripwire          # the project folder, seen from Linux
python3 -m venv ~/tripwire-venv && source ~/tripwire-venv/bin/activate
pip install -r requirements.txt
python tests/check_btauth.py        # should print ALL PASSED

# 1. Wallets: one owner/validator coldkey and hotkeys. Keep your keys to yourself.
btcli wallet new-coldkey -w owner
btcli wallet new-hotkey  -w owner -H validator
btcli wallet new-coldkey -w miner
btcli wallet new-hotkey  -w miner -H default

# 2. Get testnet TAO (faucet / Bittensor Discord), then create and start the subnet.
btcli subnets create --network test -w owner -H validator    # note the NetUID
btcli hparams start  --netuid <N> --network test -w owner

# 3. Register the miner hotkey (the owner's hotkey is registered at creation).
btcli subnets register --netuid <N> --network test -w miner -H default

# 4. Run a miner and publish its endpoint.
python -m neurons.miner --netuid <N> --network test --wallet.name miner --wallet.hotkey default --port 8091
btcli misc axon set --netuid <N> --ip <public ip> --port 8091 --network test -w miner -H default

# 5. Run the validator. The subnet owner's hotkey holds the owner stake, so it
#    gets a validator permit without staking more.
#    --local-miner: reach your own miner on this machine directly instead of
#    looping out through your router to the public IP.
python -m neurons.validator --netuid <N> --network test --wallet.name owner --wallet.hotkey validator     --local-miner <miner hotkey ss58>=http://127.0.0.1:8091
```

**Being reachable by other validators.** Other people's validators reach your
miner at the public IP you publish. On a home PC that means forwarding the
port on your router, and, because WSL2 sits behind its own network layer, from
Windows into WSL as well. For the hackathon demo, running your own validator
with `--local-miner` is enough. For a public miner, a small cloud Linux server
avoids both problems.

Commands are for `btcli` from bittensor 11.3 (`-w` = coldkey wallet, `-H` = hotkey). Check `btcli <command> --help` if your version differs.

## How to win as a miner

Replace `predict_batch` in [`neurons/miner.py`](neurons/miner.py). The
reference model only reads the domain name, so everything else is your edge:

- **Registration data:** domain age, registrar, privacy proxy, nameservers.
- **Infrastructure:** hosting ASN, IP reputation, shared hosting with known
  scams, fast-flux DNS.
- **Certificates:** issuer, SAN list (many brands on one certificate),
  issuance bursts.
- **Content:** fetch the page, screenshot it, run a brand/logo vision model,
  detect wallet-connect or seed-phrase forms.
- **Calibration:** you're paid for *probabilities*, and only ~0.1% of new
  domains turn out to be scams. Uncalibrated, the reference model's raw
  scores average 13% and its skill is −24; calibrated, they average 0.1%.
  Calibrate on resolved history (Platt or isotonic).

Running the unmodified reference model earns nothing: skill is measured
against it. You're paid only for what you add on top.

## Go-to-market

- **Product:** a scored feed of new domains plus a lookup API, priced per
  call or by subscription. Its value is lead time: how many hours before
  existing blocklists a domain gets flagged.
- **Buyers:** crypto wallets and browser extensions (warn before
  wallet-connect), email security gateways, MSPs and SOC teams, registrars and
  hosting providers (abuse detection), exchanges (protecting users from
  impersonation).
- **First customers:** wallet teams in the Bittensor and Solana ecosystems.
  TAO-themed phishing domains (fake wallets, fake "earn TAO" sites) are
  reported regularly by public phishing trackers.
- **Sustainability beyond emissions:** feed revenue funds subnet buybacks.
  Validators can also resell the highest-confidence calls as a premium tier.
- **Roadmap:** testnet (this hackathon) → public dashboard of lead time vs.
  blocklists → free browser-extension pilot → paid API → mainnet.

## Related work

*PhishGuard* (a HackQuest idea-stage project) proposes scanning URLs that users
submit, using vision AI. Tripwire does something different:
- It **predicts before any listing**, on domains no user has reported yet.
- It specifies an **objective, delayed ground truth with defences against
  poisoning**.
- It ships a **working mechanism** with an adversarial simulation, in place of
  an architecture sketch.

The two could be complementary: Tripwire's early flags could be fed to a
URL scanner.

## Limitations (honest)

- **Single-operator testnet.** Subnet 681 runs one validator and one miner,
  both ours. The miner's endpoint isn't published publicly (a home PC sits
  behind NAT and WSL), so other validators can't reach it yet; a small cloud
  server fixes that.

- **Scams are rare, so scores take time.** About 56 new domains a day end up
  listed. The validator covers the whole daily list to collect them, and
  shrinkage holds a miner's weight back until it has been tested on enough
  scams.
- **Two feeds carry the labels.** OpenPhish's free feed is too small to list
  any of the new domains we checked, and the other two never overlap, so the
  2-feed quorum rarely fires and the 48-hour rule does the work. More feeds,
  ideally ones with review, would make the ground truth stronger.
- **Paying only for improvement can mean paying no one.** In the weaker-signal
  simulation (1.6) the researchers didn't beat the free model out of sample,
  so no miner earned and the weight went to the burn uid. That's intended,
  but a young subnet whose miners can't yet beat the reference model emits
  nothing to miners until someone does.
- **Label noise:** some scams are never listed, and feeds make mistakes.
  Proper scoring stays incentive-compatible under noise, and the quorum and
  persistence rules reduce the mistakes, but they can't remove them.
- **Feed coverage:** three independent free feeds is a start. Free feeds
  change (URLhaus moved behind an API key in Oct 2026). More independent
  feeds make the quorum stronger and poisoning harder. Re-run
  `tests/check_feed_overlap.py` when adding one.
- **Task sources:** WhoisDS is the default. crt.sh (`--source ct`) is often
  slow or down. `--domains-file` takes any list.
- **The 7-day horizon** means a new miner waits about a week for its first
  score. That's inherent to forecasting a real outcome, and it's also part of
  what defeats weight copying.

## Layout

```
tripwire/scoring.py        incentive mechanism (Brier skill, shrinkage, dedupe, weights)
tripwire/ground_truth.py   oracle: quorum/persistence labels, intake filter, live feeds
tripwire/features.py       domain features (brands, keywords, TLDs, typosquats), PSL handling
tripwire/data/             Public Suffix List (publicsuffix.org, MPL-2.0)
tripwire/model.py          reference miner model, calibrated on real outcomes
tripwire/protocol.py       JSON wire protocol + validation
tripwire/auth.py           btauth/1 signing (live) and localhost mock
tripwire/task_source.py    fresh domains: WhoisDS daily registrations, crt.sh, or a file
tripwire/validator_core.py validator loop, state, querying
tripwire/sim_world.py      synthetic domains + slow, noisy feeds
neurons/miner.py           miner (live + mock)
neurons/validator.py       validator (live + mock)
sim/run_simulation.py      adversarial simulation at real-world rates + ablations
sim/backtest_real.py       real-data check: how many new domains get listed
sim/calibrate_reference.py fit/test the reference model's calibration on real days
tests/                     unit tests + live checks (btauth, testnet read, feeds, feed overlap)
scripts/localnet_*.{sh,py} local chain: run it, set up subnet/keys, end-to-end + weights check
```
