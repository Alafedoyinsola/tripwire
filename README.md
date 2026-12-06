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
> real wallet company, and listed by nobody yet. Tripwire's reference
> miner scores it at 0.89.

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

1. **Tasks.** Each round the validator samples domains registered yesterday
   (WhoisDS daily list, ~70k a day; Certificate Transparency or a file also
   work) and
   **drops any domain already on a threat feed** (the *intake filter*). Task ids
   are random each round.
2. **Answers.** Miners return a probability `p ∈ [0, 1]` per domain over
   signed HTTP (Bittensor v11 `btauth/1`).
3. **Ground truth.** After a 7-day horizon a domain resolves to **1** if it was
   listed by **≥ 2 independent feeds**, or by one feed **for ≥ 48 hours**.
   Otherwise it resolves to **0**. The feeds are OpenPhish, CERT Polska and
   Phishing.Database: free, no API keys, and **measured to be independent**
   (0–27% overlap; see `tests/check_feed_overlap.py`). Phishing Army was
   dropped after the measurement showed it repackages the other two.
4. **Score.** The **Brier skill score**: improvement over the constant forecast
   "every domain is a scam with probability = base rate". It is a *strictly
   proper* scoring rule, so reporting your true belief is the only way to
   maximise expected reward. A missing or malformed answer counts as the
   base-rate forecast, worth exactly zero.
5. **Shrinkage.** Skill × n / (n + 30). A handful of lucky answers isn't skill.
6. **Dedupe.** Miners whose answers are near-identical (≥ 95% within 0.02 over
   ≥ 20 shared tasks) form a group. **Only the group's best member is paid**,
   with ties going to the earliest-registered hotkey.
7. **Weights.** max(0, skill)² normalised, set with `bt.set_weights`, which
   applies the subnet's **commit-reveal** setting automatically, so validators
   can't copy each other's weights.

### Attacks and how each is closed

| Attack | What the attacker does | Defence | Evidence (simulation) |
|---|---|---|---|
| Lazy miner | Always answers 0.2, or always 1.0 | Proper scoring vs. base rate | Skill ≤ 0, paid 0% |
| Random / broken miner | Noise, garbage JSON, timeouts | Invalid answer = base-rate forecast = 0 skill | Paid 0% |
| Blocklist lookup | Copies today's blocklists | Intake filter: listed domains are never asked | Without the filter it takes **29.6%**; with it, **0%** |
| Ground-truth poisoning | Calls clean domains scams, then reports them to a feed | Quorum of 2 independent feeds, or a listing that survives 48h of review | Without it the poisoner takes **51.5%**; with it, **1.5%**, less than if it had not cheated |
| Sybil farming | Runs one model on many hotkeys | Dedupe, winner-takes-group | 4 hotkeys earn what 1 would |
| Copycat | Clones a top miner's outputs | Dedupe: the copy must *beat* the original to be paid | Copy paid 0% |
| Overconfidence | Rounds a good model to 0/1 for "accuracy" | Proper scoring punishes miscalibration | Earns less than the honest version of the same model |
| Lucky newcomer | Few answers, all right | Small-sample shrinkage | Weight grows only with evidence |
| Weight copying (validators) | Copies another validator's weights | Commit-reveal via `bt.set_weights`, plus a 7-day label delay | — |

## Proof it works

### 1. Adversarial simulation

`python -m sim.run_simulation` puts 2 honest miners against 11 lazy, broken,
copying and cheating ones for 30 simulated days (4,600+ resolved domains). It
compares a naive first-draft mechanism, the full Tripwire mechanism, and
Tripwire with each defence switched off in turn. Full output:
[`sim/report.md`](sim/report.md).

| Mechanism | Honest miners' share |
|---|---:|
| Naive (accuracy, any listing counts, no filter, no dedupe) | 17.8% |
| **Tripwire** | **57.1%** |
| Tripwire minus intake filter | 52.6% (lookup cheater takes 29.6%) |
| Tripwire minus quorum/persistence | 29.9% (poisoner takes 51.5%) |
| Tripwire minus proper scoring | 18.2% |
| Tripwire minus dedupe | 28.6% |

Every defence pulls its weight. (The rest of Tripwire's emissions go to the
first hotkey running the public reference model, and a little to a good but
overconfident model. Both are legitimate, just lower-effort.)

### 2. End-to-end over real HTTP

Real miner processes, real HTTP, the real validator loop, a simulated world
with an accelerated clock:

```text
final weights:
  resolved tasks: 1800  scams: 255  filtered as already listed: 132
           alice  weight 100.0%  skill +0.431  answered 1800/1800
         offline  weight   0.0%  skill +0.000  answered 0/1800
     alice-sybil  weight   0.0%  skill +0.431  answered 1800/1800
            lazy  weight   0.0%  skill -0.028  answered 1800/1800
  duplicate groups (one reward each): [['alice', 'alice-sybil']]
```

### 3. Unit tests

`python -m unittest discover -s tests -v`: 15 tests. They cover propriety,
lazy strategies, overconfidence, shrinkage, dedupe and copycats, poisoning,
quorum and persistence, the intake filter, protocol hardening, and features.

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

## Quick start

Python 3.10+. The core, simulation, tests and mock mode need **no
dependencies**. Only the live neurons need the Bittensor SDK.

```bash
python -m unittest discover -s tests -v       # tests
python -m sim.run_simulation                  # adversarial simulation -> sim/report.md

# local end-to-end demo (three terminals, or background them)
python -m neurons.miner --mock --port 8091 --hotkey alice
python -m neurons.miner --mock --port 8092 --hotkey alice-sybil
python -m neurons.validator --mock --rounds 60 \
    --miners alice=http://127.0.0.1:8091,alice-sybil=http://127.0.0.1:8092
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

# 2. Get testnet TAO (faucet / Bittensor Discord), then create the subnet.
btcli --network test -w owner subnets create              # note the NetUID

# 3. Register the hotkeys on your subnet.
btcli --network test -w owner -H validator subnets register --netuid <N>
btcli --network test -w miner -H default   subnets register --netuid <N>

# 4. Run a miner and publish its endpoint.
python -m neurons.miner --netuid <N> --network test --wallet.name miner --wallet.hotkey default --port 8091
btcli --network test -w miner -H default misc axon set --netuid <N> --ip <public ip> --port 8091

# 5. Stake to get a validator permit, then run the validator.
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
- **Calibration:** you're paid for *probabilities*. Calibrate them (Platt or
  isotonic) on resolved history.

Running the unmodified reference model earns nothing for every hotkey but the
first one to run it.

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

- **Not yet run on public testnet.** Every chain write works on a local
  chain (above), but via raw calls because the local image lags the SDK.
  The SDK's own path, commit-reveal included, gets its first real run on
  testnet once test TAO arrives. Publishing a public axon address is also
  untested (localhost is refused by the chain).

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
tripwire/features.py       domain features (brands, keywords, TLDs, typosquats)
tripwire/model.py          reference miner model
tripwire/protocol.py       JSON wire protocol + validation
tripwire/auth.py           btauth/1 signing (live) and localhost mock
tripwire/task_source.py    fresh domains: WhoisDS daily registrations, crt.sh, or a file
tripwire/validator_core.py validator loop, state, querying
tripwire/sim_world.py      synthetic domains + slow, noisy feeds
neurons/miner.py           miner (live + mock)
neurons/validator.py       validator (live + mock)
sim/run_simulation.py      adversarial simulation + ablations
tests/                     unit tests + live checks (btauth, testnet read, feeds, feed overlap)
scripts/localnet_*.{sh,py} local chain: run it, set up subnet/keys, end-to-end + weights check
```
