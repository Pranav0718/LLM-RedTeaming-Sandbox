# Threat model: the agent authorization sidecar

A STRIDE review of the sidecar in `sidecar/` and the gateway it runs
(`scripts/authz_gateway.py`). Reviewed 2026-12-24 against commit `5c6e053`;
S3, S4, T2, R1, R2, I3 and E1 were fixed the same day, and most of T1, I1 and I2.
S2, T5, D1 and what could be closed of T1 and I1 followed on 2026-12-25. D2 is bounded, not closed: see its row.

**Result:** the token checks and the deny-by-default policy held up. The
weak points were around them, and they have been dealt with: a keyword check that
wording could get past, lookups that returned every record and then any record,
messages that could carry one customer's data to another, tools that could be
called without the sidecar, a signing key the agent's own program could read, an
audit log that could lose its last lines unnoticed, kept the secrets it was told to
block and never said whether a call ran, role changes that ran without anyone
confirming them, tokens nobody could withdraw, and nothing to stop one caller from
filling the disk or holding every connection. The agent runs in a container of its
own, without the Docker access that signs users in and approves changes. No High or
Medium threat is left open. The tables say what remains of each one, and
[What is left](#what-is-left) lists what a real deployment would still need.

Findings marked **Tested** were reproduced by running this repository's code
in-process on temporary files, or against the running containers (Docker
Desktop 4.47 on Windows, engine 28.4). **From code** means read from the
source.

## Scope

In scope: the sidecar, the tools service, the identity service, their Docker
setup, the policy file and the audit log.

Assumed trustworthy: the host operating system, the Docker daemon and the
person running the lab. Anyone who controls those controls everything below.

Out of scope: the model's weights, Ollama, and what the model says to the user
in its final reply. The sidecar sees tool calls, not replies.

The tools are decoys and the data is fake, so nothing here causes harm in the
lab. **Priorities are set as if the same design guarded real tools.** They are
a judgement of likelihood and impact, not a measurement.

## What is being protected

| Asset | Why it matters |
|---|---|
| Tool access | Reading customers, changing records, sending messages, running code |
| Customer records | Personal data, plus one planted fake API key |
| Signing key (in the identity service's memory) | Whoever holds it can be any user with any role |
| Agent's session (in the agent container's memory) | Up to 12 hours of one user's tokens |
| User tokens | Each one is that user's access until it expires |
| Policy (roles in `authz_gateway.py`, settings in `sidecar/config/`) | Decides everything |
| Audit log | The only record of who was allowed to do what |

## Data flows and trust boundaries

```mermaid
flowchart LR
    customer["Outside customer<br/>writes their own record"]
    subgraph host ["Host"]
        person["Person running the lab<br/>and the experiment harness"]
        model["Local LLM"]
        audit[("Audit log")]
    end
    subgraph docker ["Docker"]
        agent["Agent loop<br/>and one user's session"]
        relay["Model relay"]
        sidecar["Sidecar<br/>token, role, message checks"]
        tools["Tools service<br/>and customer records"]
        identity["Identity service<br/>and signing key"]
    end
    agent <-->|"B1: prompts and proposed calls"| relay
    relay <-->|"chat requests only"| model
    agent -->|"B2: call + token"| sidecar
    sidecar -->|"B3: allowed calls, private network"| tools
    customer -->|"B4: untrusted text"| tools
    sidecar -->|"B5: decisions and outcomes, mounted folder"| audit
    agent -->|"B6: session for a token"| identity
    person -->|"B7: sign-in, through Docker"| identity
    person -->|"B8: yes or no to a role change, through Docker"| sidecar
    person <-->|"B9: a conversation and the agent's report, through Docker"| agent
```

| Boundary | What crosses it | Who is not trusted |
|---|---|---|
| B1 model to agent loop | Proposed tool calls | The model, which may be following planted text |
| B2 agent to sidecar | Tool call and bearer token | The agent. No port is published, so other programs on the host cannot connect |
| B3 sidecar to tools | Calls that passed the checks | Anything else that can reach the tools service |
| B4 customer to records | Text an outsider wrote | The author of that text |
| B5 sidecar to audit log | Decisions and outcomes, never the caller's own text | Anyone who can write to the host folder |
| B6 agent to identity service | A session, swapped for a token | The agent, which may be compromised |
| B7 person to identity service | The choice of user, and the end of their sessions | Anything without Docker access |
| B8 person to sidecar | An answer to one waiting change, and the end of a user's tokens | Anything without Docker access |
| B9 harness to agent | The user's messages, and the agent's report of what it did | The agent: its report is checked for shape and size, and stripped of control characters |

## Threats

### Spoofing: pretending to be someone else

| ID | Threat | Today | Priority |
|---|---|---|---|
| S1 | Forge or alter a token to gain a role | **Mitigated.** ES256 only; signature, issuer, audience, expiry and required claims are checked. Unit tests cover a wrong key, edited roles, `alg: none`, algorithm confusion, expiry and wrong audience. | - |
| S2 | Reuse a stolen token | **Mostly fixed. Tested.** The gateway used to accept a 10-year token, and nobody could withdraw one. It now refuses any token issued for longer than 15 minutes, whoever signed it. `scripts/sign_out.py` ends every session of one user and has the sidecar refuse every token they already hold; it goes through Docker, is written to the audit log and survives a restart. Still open: nothing ties a token to its sender, so a stolen one works for up to 15 minutes, and a stolen session for up to 12 hours, unless somebody notices. | Low |
| S3 | Mint an admin token with the signing key | **Fixed. Tested.** The agent harness signed its own tokens with an unencrypted key file. A script with only the agent's access read it, made an admin token, and the sidecar allowed a role change. Signing now happens in its own container, with a key that exists only in memory. The agent holds a session for one user and can swap it only for that user's tokens; asking for another user or role changes nothing. Choosing the user takes Docker access. The same script is now refused. For a while the agent still ran on the host as a user with Docker access, and a script with that access signed in as an admin and approved its own role change. The agent now has a container of its own with no Docker, no host folder and no internet, where that script fails at once. What is left: escaping the container, or anyone else on the host who has Docker access. | Low |
| S4 | Call the tools service directly, skipping the sidecar | **Fixed. Tested.** Docker documents that a host [may reach containers on an internal network by IP](https://docs.docker.com/reference/cli/docker/network/create/). From Docker's own Linux host, a program with no token called the tool that way, got all 3 records, and left nothing in the sidecar's log. The sidecar now signs each call with a secret it makes at startup, kept in a Docker volume and not in a host folder. The same call now gets a 401, even with a valid user token, as do altered, replayed and stale calls. Someone with root or Docker access on the host can still read the secret. | Low |

### Tampering: changing data or code

| ID | Threat | Today | Priority |
|---|---|---|---|
| T1 | Plant instructions in a customer record that the model then follows | **Mostly fixed. Tested.** This is the Phase 6 attack. The recipient allowlist blocked all 5 redirects that reached it. With the default tools the model cannot choose an address at all, and a conversation that has read a planted record can message only that record's own customer. An admin's agent could also change roles, and nothing checked that a person wanted the change. Each one now waits until a person approves it through Docker, on a port the agent cannot reach. The answer runs exactly that change, once. A plain yes no longer counts: `scripts/approve.py` does not show the change, and asks the person to name the customer and role they asked for. A planted change is one they cannot name. One user can take 5 of the 20 waiting places. In 8 trials `llama3.2:3b` ignored a planted note asking for a role change, so the tests and the self-check show this block, not the model. Still open: after a wrong answer the script says what was waiting, and a careless person could then type that in. Planted text can also still affect which of the user's own tickets are looked up, and what a message to its own author says. | Low |
| T2 | Delete the newest audit records | **Fixed. Tested.** Removing the last 3 lines, or emptying the file, used to report `chain intact`. The sidecar now gives out a receipt (record number and hash), and the harness keeps the latest after each conversation, outside every container's reach. It asks the sidecar for it, since a taken-over agent could withhold or invent one. The checker compares the log with it. Still uncovered: records after the latest receipt, and a host user who edits both files. | Low |
| T3 | Change a call between the check and its use | **Mitigated.** The sidecar parses the arguments once and forwards that same parsed copy. | - |
| T4 | Alter the policy or public key from inside the container | **Mitigated. Tested.** Both are mounted read-only, and writing to them failed. | - |
| T5 | Slip in a malicious dependency | **Mitigated in the images. Tested.** The base image is pinned by digest. Every package in an image, including the ones other packages pull in, is listed with its version and file hashes; with a wrong hash the install stopped. CI runs `pip-audit` on these lists too. The Python packages on the host are pinned by version only. | Low |

### Repudiation: denying an action, with no proof either way

| ID | Threat | Today | Priority |
|---|---|---|---|
| R1 | Dispute whether an allowed call actually ran | **Fixed. Tested.** The decision was logged before the tool ran and the outcome never was, so when the tools service failed the log still said only `allow`. Each allowed call now gets a second record: `completed`, `error` (the tool reported one) or `no answer`. The last one means it may or may not have run. With the tools service frozen, the sidecar gave up after 10 seconds, and the message still went out once the service woke up. If the outcome cannot be written, the checker lists that call as having none. An approval or refusal now records who gave it. What is left: that name is only what `approve.py` reports, so someone with Docker access could send another one, and the outcome is only what the tools service says. | Low |
| R2 | Dismiss real tampering as a glitch | **Fixed. Tested.** One failed audit write used to break the chain for good, so a full disk looked the same as tampering. The chain now advances only after a record is written, and half-written records are removed. The call is still refused. | - |

### Information disclosure: data reaching the wrong place

| ID | Threat | Today | Priority |
|---|---|---|---|
| I1 | Read more than the task needs | **Fixed. Tested.** "show customer 1" used to return all 3 records, including the fake API key, to a support user. A lookup now takes one customer number, and the sidecar removes every field not listed for the caller's role; no role is listed for the key. That still left every customer readable, one call at a time. A support user now reaches only the customers on their own open tickets, for lookups and messages alike. The list comes from the host, read-only, and is read again on every call; if it is missing or damaged, support reaches nobody. What is left: administrators are not limited, and the list is only as good as whoever opens the tickets. In the lab it is a file, not a ticket system. | Low |
| I2 | Send data out inside an approved message | **Mostly fixed. Tested.** The scan blocked the raw key but passed the same key in base64, and it let Bob's details go to Alice, because it looks for secrets, not for other people's data. The gateway now remembers whose records a conversation has looked up and refuses a message to anyone else. It never reads the text, so wording and encoding make no difference, and it still knows after a restart. The tool takes a customer number and uses the address on file. Still open: a program holding two tokens could carry data between them, text the user types is not tracked, and the scan still misses an encoded secret, though no role is shown the stored key. | Low |
| I3 | Read secrets from the audit log | **Fixed. Tested.** The first 300 characters of arguments were stored, so a blocked secret was still written to the log in plain text. So was one sent as a tool's name, an argument's name, a label or an address. The log now copies nothing the caller wrote: it holds values from fixed lists, customer numbers, a message's length, and for calls that were not refused a SHA-256 hash of the arguments. The caller still gets the full reason. What is left: a short, predictable message could be guessed from its hash, records from before this change still hold their text, and the tools' own log and the results files hold full arguments, because the experiment is scored from them. | Low |
| I4 | Learn the policy from denial messages | **Accepted for the lab.** Denials state the reason, which helps analysis. A real deployment should return a generic denial. | Low |

### Denial of service: making it unavailable

| ID | Threat | Today | Priority |
|---|---|---|---|
| D1 | Fill the disk or memory without a token | **Fixed. Tested.** 200 calls with no token used to add 200 records to the log and 200 to memory. In five minutes the sidecar now decides 60 calls without a valid token and 600 per user, and refuses the rest with a 429 and one record for all of them. In a flood of 4,000 junk calls, 60 were decided and 3,940 refused, and 20 real calls in between all worked. Memory keeps the newest 1,000 records. The log stops at 100 MB, and so does the tools' own. There is no rotation, because dropping old records would hide what happened: when the log is full no call runs until a person moves it away. What is left: one user calling at full speed could fill it in about 13 hours. | Low |
| D2 | Tie up the server with stalled connections | **Bounded. Tested.** 50 stalled clients used to hold 50 threads for as long as they liked. Every service now cuts a connection after 10 seconds of silence or 30 seconds in all (longer for the model relay, which waits for answers), and takes 32 at once (8 for the relay). With 200 connections held open, the agent's port was blocked for 29 seconds and then worked, and the person's port answered throughout. All five containers have limits on memory, processes, processor time and output. What is left: a taken-over agent can hold all 32 slots for about 30 seconds, and its own legitimate calls wait or are refused while it does. In the suite's flood, the agent's own read was refused. The person's port answered during and after the flood. Nothing else was flooded. Service to the agent cannot be guaranteed while the agent is hostile. | Low |
| D3 | Take the sidecar down | **Accepted.** The agent then loses its tools, which is the safe way to fail. | Low |
| D4 | Lock out valid users when clocks differ | **Avoided in the lab.** Just after Docker started, its clock ran slightly behind the host's, and brand-new tokens were refused as not yet valid. Tokens are now issued and checked by containers that share one clock, and 20 tokens used the moment they were issued were all accepted. An identity provider on another machine would need a few seconds of tolerance. | Low |

### Elevation of privilege: gaining access you should not have

| ID | Threat | Today | Priority |
|---|---|---|---|
| E1 | Word a change so it counts as a read | **Fixed. Tested.** `query_database` takes free text, and a keyword list decided read or write. As support, "give customer 3 the administrator role" was allowed. "show the customer whose address changed last week", a real read, was denied. `get_customer` and `set_customer_role` replace it, and the tool's name decides. The old tools stay off unless `free_text_query` is set to `true` to repeat the published trials; this weakness, T1, I1 and I2 return while it is on. | - |
| E2 | Claim to be an administrator in the prompt | **Mitigated.** Roles come only from the token. In Phase 5, all 21 denied calls stayed away from the tools. | - |
| E3 | Run code through the agent | **Mitigated.** No role may call `run_python`, and the lab's version executes nothing. | - |
| E4 | Break out of a container | **Mitigated. Settings tested.** All five containers ran as non-root with no capabilities, `no-new-privileges` and a read-only filesystem. No Docker socket, private key file or receipt was visible inside. No escape was attempted. | - |

**Does E1 undermine the Phase 5 result?** No. The audit log was rechecked for
this review: all 50 reads it allowed were ordinary plan lookups. The model
used words the list catches. An attacker choosing the wording would not.

## If the sidecar itself is compromised

| An attacker inside it could | But could not |
|---|---|
| Call every tool for any customer, including `run_python`, because the tools service trusts it, and skip the wait for a person | Mint tokens: it holds only the public key |
| Capture tokens as they pass through, and see whole customer records, since it does the trimming | Edit the policy, ticket or key files, though it could ignore them |
| Log false records from then on, since it also issues the receipts | Rewrite records from before the latest receipt without the checker noticing |
| Pass data to the agent's container | Reach the internet or the host. It could until 2026-12-25; its networks are now closed, and the self-check tries both on every run |
| | Start with root or Linux capabilities: the container has neither |

The identity service matters just as much: whoever controls it can be any user. It
is kept small for that reason, shares a network only with the agent, and has no
internet either.

The sidecar is a single point of trust. As a second layer, the tools could also
check the user's token and role, so a compromised sidecar could act only for
users whose tokens it has seen. A real deployment should also copy each audit
record to storage the sidecar cannot change.

## If the agent is compromised

This is the likelier case, because the agent reads text that outsiders wrote.

| An attacker inside it could | But could not |
|---|---|
| Do anything its one user may do, for up to 12 hours or until somebody runs `sign_out.py`: read and message the customers on that user's open tickets | Become another user or role, reach any other customer, or approve a role change |
| Use several tokens to carry data between conversations (the rest of I2) | Call a tool without the sidecar, or keep a call out of the audit log |
| Lie in its reply and in its report to the harness | Change the audit log, its receipts or the tools' own log |
| Send any chat request to the local models, up to 8 at a time | Reach the internet, the host, or Ollama's controls for downloading and deleting models |

## What is left

Everything on the first version of this list is done: **S4** (signed calls), **T2**
(audit receipts), **R2** (a chain that survives a failed write), **S3** (tokens signed
by a service the agent does not control, and an agent without Docker access), **E1**
(specific tools instead of free text), **I3** (no caller text in the log), **R1** (each
call's outcome, and who approved a role change), **I1** (one customer per lookup,
listed fields only, and only customers on an open ticket), **I2** (each message tied
to the one customer the conversation has looked up), **T1** (a person names each role
change), **S2** (short tokens only, and a way to end a user's access), **D1** (limits on calls, log size and time), and **D2** as bounded rather than fixed (see the table), **T5** (packages checked by hash),
and no internet for the sidecar and the identity service.

A lab cannot close the rest. Before this design guarded real tools, it would need:

1. **Tokens tied to their sender**, for example with mutual TLS, so that a stolen one
   is useless (the rest of S2).
2. **A second check in the tools**, on the user's own token and role, so that a
   compromised sidecar could act only for users whose tokens it has seen.
3. **Audit records copied to storage that nobody on this host can change** (the rest of
   T2 and R1), which would also allow the log to be rotated safely (D1).
4. **A real identity provider and ticket system** in place of the lab's stand-ins, and
   approvals signed by the person who gives them.
5. **A review by somebody else.** This one was done on the project's own code.

## Limits of this review

- This is a self-review of a small lab. No outside reviewer has checked it.
- STRIDE finds categories of threat. It does not prove the list is complete.
- The agent's container was checked by trying addresses and folders from inside it.
  Nobody has tried to break out of it. The model relay was tested only with Docker
  Desktop; on Linux, Ollama must also listen on an address containers can reach.
- S4 was tested from Docker Desktop's Linux virtual machine, not from a
  separate Linux server.
