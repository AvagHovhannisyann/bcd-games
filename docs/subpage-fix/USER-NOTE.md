# The "4 KB page" fix (ml2331): what to do on the iPad

## What was wrong

Windows hands out memory in small 4 KB pieces. The iPad's system works in bigger 16 KB blocks, so one block holds four Windows pieces.
When a game (or the emulator inside BCD) locks one of the four pieces, the iPad can end up locking the whole block. The game then
gets told "you may not write here" about memory it is allowed to write. Your game received about 237,000 of these false errors, lost the
writes and stayed on a black screen.

This build adds:

- a fix that recognises these false errors and completes the access instead of passing the error to the game;
- clearer log lines that show what happened;
- a small self-test program you can run instead of the game.

**The fix is on by default.** You only need `bcd.cfg` to run the self-test, or to switch the fix off
(`env.MADEIRA_SUBPAGE_FIX = 0`) if a game that worked before stops working.

## 1. Install

You need a BCD build that includes this change: its log has a line starting with `[subpage-fix] ml2331`. I could not build the app
here, because building an iPad app needs a Mac. The app comes from BCD's usual build.

Install that build the way you installed the last one (sideload the new file over the old app). Your games and settings stay.

## 2. Run the self-test (about one minute)

1. In the Files app, open **On My iPad › BCD** and open `bcd.cfg` (create it if it is not there).
2. Add this line at the end and save. It must be exactly as written, on its own line:

   ```
   env.MADEIRA_SUBPAGE_SELFTEST = 1
   ```

3. Start **any** game from the library. Instead of the game, BCD runs its test program. It shows nothing on screen and ends after a
   few seconds. That is normal.
4. Send the log (Send Log in BCD), or open `bcd-log.txt` in the same folder.

In the log, look for lines that start with `[subpage-test]`. The last one should read:

```
[subpage-test] rev=ml2331 pid=... RESULT PASS 17/17 (2 GAP: known 16 KB host page limit, not a failure)
```

- **PASS**: that check worked.
- **GAP** (two of them, `a.readonly-enforced` and `f.copy-readonly-faults`): expected. On the iPad, a single locked 4 KB piece next to
  unlocked ones cannot be enforced. This build does not change that, on purpose: enforcing it would break other things.
- **FAIL**: please send that log.

**Optional, and very useful to me:** run the test a second time with the fix off. Add the line
`env.MADEIRA_SUBPAGE_FIX = 0`, start a game again and send that log as well. Then delete that line again. Some FAIL lines are expected in this run: they show the
original problem, and which lines fail tells me which cause it was.

5. **Afterwards, delete the line `env.MADEIRA_SUBPAGE_SELFTEST = 1`.** Otherwise every start runs the test instead of the game.

## 3. Play the game with the fix

Make sure `bcd.cfg` has no `env.MADEIRA_SUBPAGE_FIX = 0` line (the fix is on by default). Start the game that showed the black screen. The log shows the fix working when:

- near the start there is a line `[subpage-fix] ml2331 fix=1 ...` (the switch was read);
- there are lines `[subpage-fix] ml2331 #1 emulated a ...`, or `[subpage-diag] ml2331 summary ...` lines that count "emulated" or
  "relaxed" (the fix completed accesses);
- there is **no** `[subpage-storm]` line that ends in `most were false (MADEIRA_SUBPAGE_FIX=1)`. A `[subpage-storm]` line means one
  16 KB block sent 1,000 "you may not" errors to the game, and it says how many of them were false. `most were genuine` means errors
  that Windows would give too, so that line is not this problem;
- `detach-wait: presents=` is followed by a number above 0 (the game drew pictures).

## 4. What to send back

- the log of the self-test run with the fix on;
- the log of the self-test run with the fix off, if you did it;
- the log of the game run with the fix on, even if it worked.

Send Log codes are enough. If the game still hangs, the `[subpage-diag]`, `[subpage-prot]` and `[subpage-exc]` lines in that log show
what happened.

## 5. Settings, if ever needed

Every line goes in `bcd.cfg` as `env.NAME = value`. Lines starting with `#` are ignored.

| Line | What it does |
|---|---|
| `env.MADEIRA_SUBPAGE_FIX = 0` | turns the fix off, exactly as build 1009 (no line, or `1`: on) |
| `env.MADEIRA_SUBPAGE_SELFTEST = 1` | runs the self-test instead of the game (remove the line afterwards) |
| `env.MADEIRA_SUBPAGE_EMULATE = 0` | a different way of completing the access; only if I ask for it |
| `env.MADEIRA_SUBPAGE_POLICY = union` | another variant; only if I ask for it |
| `env.MADEIRA_SUBPAGE_DIAG = 0` | fewer log lines; leave it out for now |
| `env.MADEIRA_FEX_TRACK_HOSTPAGE = 0` | turns off the emulator's half of the fix (no line: on); only if I ask for it |
| `env.MADEIRA_FEX_SMC_AUTO_FULL = 1` | for a game whose log shows `[fex-hostpage] volatile`; only if I ask for it |
| `env.MADEIRA_FEX_SMC = full` | a stricter emulator setting; not needed for this fix |

To undo everything, delete the lines.
