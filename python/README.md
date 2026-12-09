# Paddy

Information-theoretically secure encryption and authentication with contact
and key management (written by Claude Fable & Claude Opus).

Paddy encrypts messages with one-time pads and authenticates them with
Wegman-Carter tags. Its security rests on the key being truly random, secret
and used only once, not on any problem being hard to compute. The core binary
generates keys, encrypts and decrypts. This wrapper keeps track of contacts and
their keys, armors messages and keys as text, and tests keys for randomness.

```sh
# Alice adds Bob, generates a key for messages to him from her hardware random
# number generator, and exports a copy for him.
paddy contacts add bob
paddy generate bob:k1 /Volumes/usb/k1.pad --size 1G --source /dev/ttyACM0

# Bob imports the copy.
paddy contacts add alice
paddy keys alice import k1 /Volumes/usb/k1.pad

# Alice encrypts, and Bob decrypts.
echo "meet at noon" | paddy encrypt bob:k1 --armor > msg.txt
paddy decrypt alice:k1 msg.txt
```

`paddy --help` and `paddy <command> --help` list every command and option.
This document explains how to use Paddy safely, and why it works as it does.

## Why use Paddy?

Almost all encryption in use today is *computationally* secure: breaking it is
believed to take more computing than anyone has. That belief hasn't been
proven for any cipher, signature or key exchange, and it holds only until
someone finds a better attack.

Suppose someone does. A weakness turns up in AES, or in the lattice problems
that post-quantum key exchange depends on, or a large quantum computer is
built. Anyone who recorded your traffic in the years before can now read it,
and nothing you do afterwards helps: a message that has been sent can't be
encrypted again.

Paddy's two building blocks don't depend on that belief:

- **A one-time pad** encrypts each byte by XORing it with a key byte that is
  used for nothing else. The ciphertext is then equally consistent with every
  message of its length, so it tells an attacker nothing, whatever they can
  compute.
- **A Wegman-Carter tag** authenticates each message with key bytes that are
  used for nothing else. A forger can do no better than guess, and the chance
  that a guess is accepted has a [fixed bound](#authentication-is-bounded)
  that no amount of computing raises.

Both are *information-theoretically* secure. A message that Paddy protects
today is as safe from the mathematics and the machines of the next century as
from today's.

The price is the key. It has to be truly random, as long as everything it will
ever encrypt, handed over in person beforehand, and never used twice. Paddy is
for people who can pay that price: correspondents who can meet, and whose
messages have to stay secret for longer than anyone can vouch for a cipher.

Paddy protects what a message says and who it is from. It doesn't hide that
you are communicating, when, or roughly how much, and it can't protect a
message on a compromised computer.

## Installing

Paddy needs a recent stable Rust toolchain for the core, and Python 3.12 or
later for the wrapper. It runs on Unix and Windows. From the root of the
repository:

```sh
cargo install --path .                # the core, into ~/.cargo/bin
pip install -e 'python/[selftest]'    # the wrapper, with randeval for `paddy selftest`
```

The `selftest` extra installs randeval, and NumPy and SciPy with it, which only
[`paddy selftest`](#testing-keys) needs. Leave it out (`pip install -e python/`)
if you won't test keys.

Both programs are called `paddy`. The wrapper doesn't look for the core on
your `PATH` under that name, but in these places, in order:

1. the file that the `PADDY_CORE` environment variable names;
2. `paddy-core` on your `PATH`;
3. `target/release/paddy` in the repository, which `cargo build --release`
   makes, for an editable install like the one above;
4. `~/.cargo/bin/paddy`, or `$CARGO_HOME/bin/paddy`.

If `paddy --help` prints the core's three-line usage instead of the wrapper's
help, `~/.cargo/bin` comes before the wrapper on your `PATH`. Put the
wrapper's directory first.

## Usage

### Contacts

A *contact* is someone you exchange messages with. Each has a username, and a
card of optional details: a name, an AKA, pronouns, a description, and any
fields of your own.

```sh
paddy contacts add                # prompts for the username and the card
paddy contacts add bob            # adds bob with an empty card
paddy contacts                    # lists contacts, and how many keys each has
paddy contacts info bob           # shows bob's card
paddy contacts edit bob           # edits it as JSON, in $VISUAL or $EDITOR
paddy contacts rename bob robert
paddy contacts copy bob bob2      # copies the card, never the keys
paddy contacts delete bob         # erases bob's keys too
```

### Keys

A *key* is a file of random bytes that you share with a contact: the pad. A
key is named `username:keyname`.

```sh
paddy generate bob:k1 --size 1G --source /dev/ttyACM0
paddy keys bob                          # lists bob's keys, and how far each has been used
paddy keys bob export k1 /Volumes/usb/k1.pad
paddy keys bob import k2 /Volumes/usb/k2.pad
paddy keys bob rename k1 main
paddy keys bob delete k2                # erases the key, then deletes it
```

**Sending and receiving keys are separate.** A key works in one direction: you
encrypt with a *sending key*, and your contact decrypts with their copy of it,
their *receiving key*. A two-way conversation takes two keys, one generated by
each side. Each key then has one sender, who alone decides which part of it
the next message takes: two people encrypting with one key couldn't avoid
using the same part.

So `generate` stores a sending key unless given `--receiving`, `keys import`
stores a receiving key unless given `--sending`, and `keys export` exports a
sending key unless given `--receiving`. `keys rename` and `keys delete` act on
both kinds of key with that name, unless given `--sending` or `--receiving`.

`generate` can store the key, export a copy to a file, or both. Given only a
path, it writes the key there and stores nothing. Neither `generate` nor
`keys export` ever overwrites a file.

**Keys must be large.** Encrypting uses up the key for good, at a little more
than a byte of key per byte of message: a message takes whole 1024-byte cells
(at least one), and each cell encrypts 992 bytes. So a 1 GiB key encrypts less
than 992 MiB in all, or at most 1,048,576 messages. When a key runs out you
have to meet again, so generate far more than you expect to need. `--size`
takes a whole number of MiB, such as `512M` or `1G` (a plain number is MiB),
defaults to 8 MiB, and goes up to about 4 TiB (`4194303M`).

**Data is stored under `~/paddy`**, or in the directory that the `PADDY_HOME`
environment variable names:

```text
~/paddy/CACHEDIR.TAG              asks backup software to leave ~/paddy out
~/paddy/<username>/card.json      the contact's card
~/paddy/<username>/offsets.json   how far each key has been used, for `paddy keys`
~/paddy/<username>/send/<key>     sending keys
~/paddy/<username>/recv/<key>     receiving keys
```

Usernames and keynames are lowercase letters and digits. Directories and key
files are created so that only you can access them.

A key can also be used straight from a file, by giving its path in place of
`username:keyname`. It is used and erased in place, just as a stored key is,
but `paddy keys` has no record of it. An armored key has to be imported first.

### Encrypting and decrypting

```sh
paddy encrypt bob:k1 report.pdf -o report.enc
paddy decrypt alice:k1 report.enc -o report.pdf
```

Both commands read standard input and write standard output by default, and
report on standard error which part of the key they used. `encrypt` won't
write binary to a terminal. `decrypt` shows a terminal only text: UTF-8, with
no control characters but tabs and line breaks. Anything else would be garbled
on the screen, so it is saved to a new file in the current directory instead,
such as `paddy-decrypted-3f9a1c0b2d4e.bin`, and `decrypt` says which. With
`-o`, a file that is already there is replaced, but only once the result is
complete. A named pipe or a device, such as `/dev/null`, is written to as it
is.

`encrypt` takes the first unused stretch of the key that is long enough,
erases it from the key file, and then writes the message. `decrypt` finds
where in the key the message begins, and checks the message's tag before
anything else. If the tag is wrong, it outputs nothing and changes nothing. If
it is right, it erases the same part of the receiver's key, and then writes
the data. So:

- **A message can be decrypted once.** Keep the output. The pad is erased
  before the data is written, so data that can't be written is lost. Paddy
  makes sure before it starts that it can create the output file or, on a
  terminal, a file to save data that isn't text in.
- **The sender can't decrypt their own message.** Keep what you encrypted if
  you will need it.
- **Messages can be decrypted in any order.** Messages that arrive in the
  order they were sent are found fastest: see
  [Why send the offset?](#why-send-the-offset)
- **Messages are padded**, so that their length reveals less. See
  [Why Padmé?](#why-padmé)
- **Ctrl-C doesn't stop a command that has started to use the pad.** The
  command finishes first, as stopping partway would lose the message.

### Binary and armor

A message is written in one of two ways:

| | Option | Written as | For |
| --- | --- | --- | --- |
| Binary | (default) | Raw bytes | Files, and channels that carry bytes. The most compact. |
| Armor | `--armor` | Base64 between `BEGIN` and `END` lines | Email, chat, anything that carries text. |

```text
--- BEGIN PADDY MESSAGE ---
lJtKq5sYqgv1nfgtMq7R8mKUShV4wvKetDC/9WVvxIVX+9GYFor3vsZDg9NMZ7ek
--- END PADDY MESSAGE ---
```

`decrypt` needs no option to read armor: it recognizes a block by its `BEGIN`
line, even after other text (the rest of an email, say).

A message with up to 28 bytes of data is 48 bytes as binary, and 64
characters as armor. A message that [carries its
offset](#why-send-the-offset) is 12 bytes longer: 60 bytes, or 80 characters.

Keys can be armored too, with `generate --armor` and `keys export --armor`. A
key block has a checksum line unless `--no-checksum` is given, and
`keys import` verifies it. `keys import` recognizes an armored key without
being told.

## Generating truly random keys

A one-time pad is unbreakable only if the pad is *truly* random: every bit
comes from an unpredictable physical process, and none is computed from
another. This is the easiest requirement to get wrong, because bad pad looks
exactly like good pad.

### Why the operating system's generator isn't enough

`/dev/urandom`, `getrandom()` and their equivalents don't output physical
randomness. They collect a seed of a few hundred bits from physical events,
and stretch it into an endless stream with a cipher. That is right for almost
every purpose, and wrong for this one.

A pad made by a pseudorandom generator is the keystream of a stream cipher,
whose real key is the generator's seed. Encrypting with it is using that
cipher, not a one-time pad: it is exactly as strong as the cipher, however
large the pad. The computational assumption that Paddy exists to avoid is
back, and nothing looks wrong.

`paddy generate` mixes the operating system's generator in all the same. It
XORs together everything that it reads, and the operating system's generator
is always one of its sources. XORing in bytes that are independent of a key
can't make the key less random, and it hides a hardware source's bias from
anyone who can't break the generator. It doesn't remove the bias, though, and
it can't make a source that has failed random again: if every other source is
broken, the key is exactly as strong as the operating system's generator, and
looks just as random.

So the operating system's generator can't be the only source. When it is,
`generate` warns you. Take the warning seriously.

### The risks of RDSEED

`--rdseed` mixes in the CPU's hardware random number generator, which the
RDSEED instruction reads. It draws on a physical noise source inside the CPU,
and is available on x86 only. Using it has two risks.

- **Its designs aren't public.** Nobody outside the manufacturer can inspect
  the circuit, and software can't tell real noise from a good imitation of it.
  You have to trust the CPU's manufacturer to have built the generator
  correctly, and not to have weakened it.
- **Some CPUs have broken implementations.** AMD processors older than Zen
  (family 17h) are known to be faulty, and `--rdseed` refuses them. Others
  have been found to return a constant while reporting success, and some
  virtual machines advertise the instruction and never deliver. Paddy doesn't
  check what RDSEED returns, and the operating system's generator, mixed in,
  makes the output of a broken one look random.

Use it in addition to another source, not instead of one. Apple silicon and
other ARM processors have no RDSEED, and need `--source`.

### Using another source

Use a hardware random number generator of your own choosing, such as a USB
TRNG, preferably one whose design is open to inspection.

```sh
# A device, wherever yours appears:
paddy generate bob:k1 --size 1G --source /dev/ttyACM0

# Or a program that reads one:
your-trng-tool | paddy generate bob:k1 --size 1G --source -
```

`--source` can be given more than once, and every source is mixed in. Each
has to supply the whole key: if one ends sooner, `generate` fails and keeps
nothing.

`--source` also accepts a regular file of random bytes that were collected
earlier. Use each such file once, and then erase it. Two keys made from one
file are the same bytes XORed with different output of the operating system's
generator, so each is as strong as that generator, and no stronger.

A key from another source can also be added with `keys import --sending`. The
two commands differ in more than syntax:

- **`generate --source` reads its sources as it makes the key**, and mixes in
  the operating system's generator. Use it whenever the source can be read on
  the computer that will hold the key.
- **`keys import --sending` takes a key that already exists** as a file, such
  as one generated on another computer. Paddy can't know where the file came
  from, whether it has been used, or who else has a copy: all of that is yours
  to be sure of. Every part of it that hasn't been erased counts as unused, so
  importing a copy of a key that has already encrypted something leads
  straight to [using pad twice](#why-erase-the-pad-after-use). `keys import`
  refuses a device, which would never end.

### Testing keys

`paddy selftest` runs randeval's statistical test battery on a key, which
includes tests from NIST SP 800-22, Dieharder and NIST SP 800-90B. It needs the
wrapper's `selftest` extra (see [Installing](#installing)).

```sh
paddy selftest bob:k1                   # bob's sending and receiving keys named k1
paddy selftest k1.pad --sample-size 1M  # a key file, raw or armored
```

It tests a random sample of the key's unused cells, 256 KiB by default, which
takes about a minute on a recent laptop. `--sample-size all` tests every
unused cell, but some of the tests take time that grows with the square of the
sample, so a large sample is slow.

At a 1% significance level, a truly random key fails about one test in a
hundred. So `selftest` judges the number of failures against what chance
would give: `PASS`, `WARN` (more than chance would usually give: run it again
to test a fresh sample), or `FAIL` (don't use the key). `generate` and
`keys import` don't run it for you.

**The tests have limits.** They catch a source that is clearly broken: stuck,
biased, repeating, or dead for a stretch. They can't show that a key is
random. The output of any sound cipher passes all of them, so a key from the
operating system's generator alone passes, and so does one from a generator
with a back door. And since `generate` mixes in the operating system's
generator, its keys pass even if every other source is dead.

So testing a key that `generate` made tells you little about its sources. To
test a hardware source, test what it outputs on its own:

```sh
head -c 1048576 /dev/ttyACM0 > sample.bin
paddy selftest sample.bin
```

A source that outputs nothing but zeros shows up as a key whose every cell
has been used. Passing is necessary but far from sufficient, and no substitute
for knowing where your randomness comes from.

## Keeping keys safe

Whoever has a copy of a key can read every message that it encrypts, and forge
messages that the receiver will accept. No mathematics protects the key
itself. That is up to you.

### Exchange keys in person

A key has to get from one of you to the other, and **the system is only as
secure as the way it gets there**. If you send a key over an encrypted
connection, every message that it encrypts is as strong as that connection's
cipher and no stronger: the assumption that Paddy removes is back, at the
weakest point.

Hand the key over in person, on a drive that doesn't leave your hands until it
is in theirs.

If the drive may not be reliable, export the key with `--armor`. A raw key
file carries nothing that detects damage, and a message's tag depends only on
the 32 bytes of key where the message's pad begins: a copy that is damaged
anywhere else decrypts wrongly, and nothing shows it. An armored key has a
checksum, which `keys import` verifies.

**Once you both have the key, the copy that carried it is a liability.** Erase
it, and treat the drive as described below. Paddy can't tell an old copy of a
key from a new key:

- **Importing an old copy as a sending key brings back pad that has been
  used.** Its used parts are no longer erased, so new messages are encrypted
  with pad that old ones used. See
  [Why erase the pad after use?](#why-erase-the-pad-after-use)
- **Restoring `~/paddy` from a backup does the same** to every sending key
  that was used after the backup was made. `~/paddy` is in your home
  directory, which backup software copies unless it is told not to. Tell it
  not to: see [Keep keys out of backups](#keep-keys-out-of-backups).
- **An old copy of a receiving key decrypts old messages again**, so copies of
  messages that were already received are accepted as if they were new.

### Keep keys out of backups

Paddy asks backup software to leave `~/paddy` out with a
[cache directory tag](https://bford.info/cachedir/): a file in it named
`CACHEDIR.TAG`. Paddy makes the tag when it creates `~/paddy`, and adds one to
a `~/paddy` that lacks it whenever it adds a contact or stores a key. But not
all backup software looks for the tag, and some looks only when told to:

- **borg, restic and GNU tar** leave a tagged directory out when given
  `--exclude-caches`. Add it to whatever runs your backups.
- **Time Machine**, on macOS, ignores the tag. Exclude `~/paddy` with:

  ```sh
  tmutil addexclusion ~/paddy
  tmutil isexcluded ~/paddy    # to check
  ```

  The exclusion is kept on the directory, so it stays if the directory is
  moved, and is lost if it is deleted and created again.
- **Other software** has to be told in its own settings to exclude `~/paddy`.

Excluding `~/paddy` doesn't remove it from backups that were made before. Treat
those as you would [any drive that has held a key](#keep-drives-physically-safe-even-after-deletion).

A directory that `PADDY_HOME` names is tagged only if Paddy creates it, as one
that was already there may hold other files, which the tag would leave out too.
If everything in it should be left out, tag it yourself:

```sh
printf 'Signature: 8a477f597d28d172789f06886806bc55\n' > "$PADDY_HOME/CACHEDIR.TAG"
```

### Keep drives physically safe, even after deletion

Paddy overwrites used pad, and the keys that you delete, with zeros, in place.
`keys delete` and `contacts delete` erase a key before they remove it, and a
key left behind by an import or a generation that was killed is erased with
the contact. That is as far as software reaches. SSDs move data between blocks
as they wear, copy-on-write filesystems and snapshots keep old versions, and
backups keep whatever they copied. Data that has been erased may still be
recoverable by forensic analysis of the drive.

- **Guard every drive that has held a key**: the one that carried it, and the
  one that `~/paddy` is on. Keep it physically safe for as long as the
  messages matter.
- **Destroy it physically when you are done with it.** Erasing or
  reformatting a drive isn't enough.
- **Encrypt the volume that keys are on.** Disk encryption is only
  computationally secure, but it is one more thing an attacker has to get
  through to recover erased data.
- **Protect memory too.** Paddy holds whole messages in memory, and doesn't
  wipe them or the pad, or keep them from being written to swap, a
  hibernation image or a core dump. Use encrypted swap or none, and keep no
  core dumps.

## Design decisions

### Why erase the pad after use?

`encrypt` overwrites the cells that a message used with zeros, and makes sure
that they reach the disk, before it writes the message out. `decrypt` does the
same once the tag is checked, before it writes the data. A cell that has been
erased counts as used, and neither command uses it again.

**It prevents many-time pad attacks.** This matters most. A one-time pad that
is used twice isn't weakened: it is broken. XORing the two ciphertexts cancels
the pad and leaves the XOR of the two messages, from which both can usually be
recovered. Authentication fails too: two tags made with one MAC key are enough
to work out the key, and to forge with it. Reused pads are how one-time pad
systems have been broken in practice, the Soviet traffic that the Venona
project read among them.

**It leaves nothing else to keep track of.** Paddy doesn't record where the
next message goes. `encrypt` takes the first unused stretch of the key that is
long enough, so the key file is its own record of what has been used, and
can't fall out of step with it. `offsets.json` only remembers how far each key
has gone, for `paddy keys` to show, and nothing else reads it.

**It prevents replay attacks.** Once a message has been decrypted its pad is
gone, so a second copy of it can't be decrypted or taken for a new message.
Paddy needs no list of the messages it has seen.

**It limits what a stolen key reveals.** A key that is taken later can't
decrypt recordings of the messages that it has already encrypted or decrypted.

It has limits:

- **Only this copy of the pad is erased.** The file that carried the key, a
  backup, or an export still has all of it. See
  [Exchange keys in person](#exchange-keys-in-person).
- **Erasing comes first.** A crash, or a failure to write the output, after
  the pad is erased loses the message or the data for good. But nothing
  leaves Paddy until its pad has been erased, so an interruption never leaves
  pad that could be used twice.
- **What is overwritten isn't always gone.** See [Keep drives physically
  safe](#keep-drives-physically-safe-even-after-deletion).
- **The key file has to be writable**, so a key on read-only media can't be
  used.
- **Other programs can get in the way.** The core locks a key while it uses
  it, and another Paddy command that needs the key stops with an error until
  it is done. Other programs may not respect the lock, so don't change a key
  file while Paddy is using it.

### Why Padmé?

Encryption hides what a message says, but not how long it is, and length gives
things away: which file was sent, or which of two answers. Padding every
message to one fixed size wastes most of the pad. Padding to a fixed block
hides little about long messages, or wastes a great deal on short ones.

[Padmé](https://lbarman.ch/blog/padme/) limits what the length leaks at an
acceptable cost. It rounds a length `L` up to a multiple of `2^(E − S)`, where
`E = ⌊log₂ L⌋` and `S = ⌊log₂ E⌋ + 1`. A padded message then reveals at most
O(log log L) bits about its length, where an unpadded one reveals O(log L),
and the padding is never more than 12% of the message.

Paddy rounds up the length of the whole message, which is the data plus 20
bytes: 4 for its length, and 16 for the tag.

- **Every message is a multiple of 16 bytes, and at least 48 bytes.** Padmé's
  own steps are smaller than that for short messages, which would tell them
  apart. So a message with no data is as long as one with 28 bytes of it.
  This seldom costs any pad, as a message uses whole 1024-byte cells either
  way.
- **Longer messages are padded as Padmé pads them**, to multiples of larger
  powers of two as they grow. From 256 bytes that adds less than 6.25%, and
  from 64 KiB less than 3.13%.
- **The [offset](#why-send-the-offset), if it is sent, is added after
  padding.**

`--min-length <bytes>` hides more: it pads the message to at least that many
bytes (rounded up to a multiple of 16), not counting the offset. The receiver
needs no matching setting, because padding is ignored on decryption.

With empty input, `--min-length` makes a dummy message of a size that you
choose:

```sh
paddy encrypt bob:k1 --min-length 4096 < /dev/null > dummy.enc   # 4096 bytes, plus 12 for the offset
```

Sent among real ones, dummy messages obscure whether any communication is
happening at all. They decrypt to nothing.

### Why send the offset?

A message doesn't have to say where in the key it begins. Without that
*offset*, `decrypt` finds it: it tries each unused stretch of the key that is
long enough, from the start of the key, until one gives a valid tag. As
`encrypt` always takes the first unused stretch, a message that arrives in the
order it was sent is found at the first try. A binary message is then
ciphertext and a tag, with no header, and every byte of it is uniformly random
to anyone without the key. Only its length shows.

But a search can take a long time. A message that arrives early, or after one
that was lost, is tried at every position before its own, and each try
computes a tag over the whole message. On a large key, that adds up. So for
keys larger than 8 MiB, `encrypt` sends the offset by default: it appends the
number of the message's first cell, and the 8 bytes `PADDYMSG`.
`--send-offset` and `--no-send-offset` decide for any key.

`decrypt` tries a message at its offset first, if it has one, and searches the
key if that fails. With `--require-offset`, it refuses a message that has no
offset, and doesn't search.

Sending the offset has costs:

- **It shows how much has been sent.** An offset tells anyone who sees it how
  much of the key has been used so far, and so how much you have sent in
  total, including what they didn't see.
- **It marks the message.** Every message that carries an offset ends in
  `PADDYMSG`.

So does searching:

- **It is slow.** At worst, it takes time in proportion to the size of the key
  times the size of the message.
- **It increases the risk of forgery**, as the next section shows.
  `--require-offset` keeps a forger to one attempt per message.

Neither way protects against reordering. Nobody can alter or forge a message,
or replay one that has been decrypted, but whoever carries the messages can
deliver them in another order, or hold one back, and the receiver can't tell.

The two can be mixed on one key.

### Authentication is bounded

A one-time pad's secrecy is perfect. Authentication can't be: a forger can
always guess a tag and be lucky. What a Wegman-Carter tag guarantees is a
bound on that luck, which holds whatever the forger can compute.

The tag is `POLYVAL_H(offset ‖ C ‖ len(C)) ⊕ s`, where POLYVAL is the
polynomial hash of AES-GCM-SIV (RFC 8452), `C` is the ciphertext, and `H` and
`s` are 16 bytes each of the key that are used for nothing else. Each attempt
at a forgery succeeds with probability at most

    (⌈L/16⌉ + 2) / 2^128

where `L` is the length in bytes of `C`, for the real message or the forged
one, whichever is longer. The forger chooses how long the forgery is, so what
bounds `L` is the key: `decrypt` refuses a message that needs more pad than
the key has before it looks at the tag.

| Key size | Each attempt, at one offset | Each attempt, searching |
| --- | --- | --- |
| 8 MiB | 2⁻¹⁰⁹ | 2⁻⁹⁸ |
| 1 GiB | 2⁻¹⁰² | 2⁻⁸⁴ |
| 1 TiB | 2⁻⁹² | 2⁻⁶⁴ |
| 4 TiB (the largest) | 2⁻⁹⁰ | 2⁻⁶⁰ |

These are worst cases, for a forgery about as long as the key (half as long,
when searching). A short forgery does far worse.

- **Searching increases the probability.** Each position that `decrypt` tries
  has a MAC key of its own, and a forgery gets an attempt at each of them,
  where it otherwise gets one. Unless `--require-offset` is given, a message
  is searched for whenever it has no offset, or fails at the one it has.
- **The probabilities are per attempt, and a rejected forgery leaves the MAC
  key in place.** `decrypt` erases pad only for an authentic message, or
  anyone could destroy a key by sending junk. So a forger who is refused can
  try again against the same MAC key, until the real message is decrypted and
  its pad erased. After `n` attempts the bound is `n` times as large.

The bound assumes MAC keys that are truly random. It is one more reason to
care [where the key comes from](#generating-truly-random-keys).

### Wire format

A message carries nothing that it can do without: no version, no key
identifier, no timestamp, and no magic number unless it carries its offset.
The overhead is 20 bytes before padding, and 12 more with the offset. That
matters most where every byte is expensive, on slow channels.

All integers are little-endian.

| Format | Layout |
| --- | --- |
| Without the offset | `E(length ‖ data ‖ padding) ‖ tag` |
| With the offset | `E(length ‖ data ‖ padding) ‖ tag ‖ offset ‖ "PADDYMSG"` |

- **Cells.** The key is divided into 1024-byte cells. The first 32 bytes of
  every cell are only ever a MAC key, and the other 992 only ever encrypt, so
  what a pad byte is used for depends on its position alone. Pad that
  encrypted guessable plaintext, such as the padding, is known to anyone who
  sees the ciphertext, and the fixed layout keeps it from ever being accepted
  as a MAC key. A cell whose first 32 bytes are all zeros has been used. Bytes
  after the last whole cell are never used.
- **A message** starts at a cell boundary and uses whole cells. `offset`
  (`u32`) is the number of its first cell, so its pad starts at byte
  `1024 × offset` of the key. The 32 bytes there are its MAC key: `H`, then
  `s`. `E(x)` is `x` XORed with the encryption bytes of its cells, in order.
  The MAC bytes of its later cells are never used, and are erased with the
  rest.
- **`length`** (`u32`) is the size of `data` in bytes, and **`padding`** is
  zeros (see [Why Padmé?](#why-padmé)). Whatever follows `length` bytes of
  data is ignored on decryption.
- **`tag`** is 16 bytes: POLYVAL with the key `H`, over three parts that are
  each padded with zeros to a multiple of 16 bytes (the offset as a `u32`,
  the ciphertext `E(…)`, and the ciphertext's length in bytes as a `u64`),
  XORed with `s`. The offset is covered whether or not it is sent, so a
  message is authentic at one offset only.
- **Armor** is base64 (RFC 4648 section 4) in lines of 64 characters, between
  `--- BEGIN PADDY MESSAGE ---` or `--- BEGIN PADDY KEY ---` and the matching
  `END` line. A `--- CHECKSUM 9EF61F95 ---` line may come before the `END`
  line: the CRC-32 of the block's decoded contents, as zlib computes it. Key
  blocks have it unless `--no-checksum` is given, and message blocks only
  with `--checksum`, since a tag already catches any change. The checksum is
  for accidents: it isn't authenticated, and anyone can rewrite it.

The small header has its price:

- **A key is at most about 4 TiB** (4,398,046,510,080 bytes): the 2³² − 1
  cells that a 32-bit offset can count. `generate` and `keys import` refuse
  anything larger.
- **A message holds at most 4 GiB of data** (4,294,967,295 bytes): what a
  32-bit length can state. Paddy holds a whole message in memory while it
  encrypts or decrypts it, so send anything large in parts.
- **A message without its offset doesn't say what it is.** Nothing in it
  marks it as a Paddy message, or says which key it needs.
- **Messages use whole cells**: at least 1024 bytes of key each, and about 3%
  more key than message.
