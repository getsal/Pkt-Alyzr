# ASCII art and animations of the TUI (Pkt-Alyzr)

All art lives as text files in `src/ics_pcap_analyzer/tui/assets/`; nothing is embedded in the code.
**Replace a file and start Pkt-Alyzr again** (`uv run pkt-alz`) to see the change. No code change is needed.

```
src/ics_pcap_analyzer/tui/assets/
  title.txt          title of the start screen
  title.toml         colours of the title
  loading.toml       settings of the waiting animation
  loading/
    robot.txt        pictures of the four animated effects
    barcode.txt
    balloon.txt
    train_small.txt
    train.txt        picture of the "scroll" mode (a long train)
    frame_01.txt ... frames of the "frames" mode (played in file name order)
```

## Common format

| Item | Rule |
|---|---|
| Encoding | UTF-8 (a BOM is accepted). Line endings: LF or CRLF |
| Characters | ASCII is recommended. Wide characters count as 2 columns. Symbols such as `{}` `[]` `:` are **shown literally** (never parsed as Rich markup) |
| Colour | Not part of the art files (see `title.toml`). Control characters such as ANSI escapes are removed (the `ESC` disappears, the rest is shown) |
| Tabs | Expanded to 8-column stops (spaces are recommended) |
| Blank lines / trailing space | Trailing blank lines and trailing spaces are ignored. Leading blank lines are kept |
| Line length | Lines need not be equal; they are padded on the right to the width of the picture |

If a file is missing or unreadable nothing fails: the title becomes the one line `Pkt-Alyzr` and the animation becomes the text `Analysing ...`.

## title.txt and title.toml (title)

| Item | Recommended / limit |
|---|---|
| Width | Up to 98 columns. The art is shown only if it fits in "terminal width − 2" |
| Height | 12 lines recommended. At most "terminal height − 16" are shown |
| Current art | 98 columns × 12 lines (shown from 100×28 upwards) |

If the art does not fit the terminal it is not cut; the title switches to the **one-line fallback `Pkt-Alyzr`** and returns to the art when the terminal is widened.
The block is centred and the lines keep their positions relative to each other.

The art is drawn **one character at a time**: the letter body `#` gets the first colour, every other character (`: . '` and the `/` frame) the second.

```toml
text = "bold bright_cyan"   # the "#" characters (the letters)
frame = "grey37"            # everything else
```

Values are [Rich styles](https://rich.readthedocs.io/en/stable/style.html): a colour name (`bright_cyan`), a hex colour (`#00d7ff`), or combinations such as `bold cyan`.
A missing file or an invalid value keeps the default.

## Waiting animation (loading.toml)

```toml
mode = "random"        # "random", "robot", "barcode", "balloon", "train", "scroll" or "frames"
candidates = ["robot", "barcode", "balloon", "train"]   # used by "random"

[robot]                # one table per effect (all keys optional)
file = "robot.txt"     # picture in loading/
fps = 6                # ticks per second, 0.5 - 30
```

- `mode = "random"` picks one of `candidates` every time an analysis starts. Names without a usable picture are skipped.
- A single effect name fixes the animation, e.g. `mode = "balloon"`.
- A missing, unknown or broken `mode` falls back to `frames` with default values.
- The classic modes remain: `scroll` (one picture crosses the screen, keys `file`, `direction`, `speed`) and `frames` (keys `fps`, `loop`). `loop` does not apply to the four effects.

### The four effects

The pictures are ordinary text files; the effects move parts of them, so keep the layout described here when you edit them.

| Effect | Picture | What moves |
|---|---|---|
| `robot` | 5 lines: antenna, face, body, legs, feet; 7 columns per robot (`ROBOT_SLOT`) | Each robot crouches (legs, then antenna are removed, 1–2 rows) and stands up again, each a little later than its left neighbour, so a wave runs along the row. The faces `[o.o]`, `[O_O]`, `[^_^]`, `[o_o]` change over time. The height is fixed |
| `barcode` | Rows of bars plus a last row with the caption between two bars | Bars are replaced at random by `┃ │ ║` or a space, so the thickness flickers. The height never changes. The letters of the last row wander within ±2 columns but keep their order |
| `balloon` | 7 lines; 6 columns per balloon (`BALLOON_SLOT`) | All balloons rise from the bottom together and line up as in the file, hold, then fly up and out one by one from the right. Then the round repeats |
| `train` | Line 1 only marks the chimney (the `o` of `o°`, the smoke starts there); the other lines are the train | The train crosses the screen from right to left and loops. Smoke puffs (`o`, `°`, `.`) climb from the chimney and drift away behind the train. 3 extra rows above the picture are reserved for the smoke |

Tuning constants (number of columns per slot, wave shape, speeds) are at the top of `tui/effects.py`.

### scroll mode (one picture crosses the screen)

- Moves `loading/<file>` over the whole width of the screen and repeats until the analysis ends.
- Every line is padded to the width of the picture first, so lines of different length move together.
- A narrow terminal needs no change to the picture: only the visible part is cut out and drawn. There is no upper limit for the width.
- Time per pass (seconds) is "(terminal width + picture width) ÷ speed".
- The screen is refreshed at most 30 times per second (above `speed = 30` several columns move per refresh).
- A wide character cut in half at an edge becomes a space. A missing `file` switches to `frames`.

### frames mode (frame by frame)

- Plays `loading/frame_*.txt` in **file name order**. Zero-pad the numbers: `frame_01.txt`, `frame_02.txt`, ...
- A single frame is allowed (a still picture). 2–30 frames are recommended.
- Keep the frames the same size to avoid jitter. Wider than the terminal is cut on the right.

## How to check

```sh
uv run pkt-alz tui path/to/capture.pcap     # the waiting screen (bigger captures give you more time to watch)
uv run pkt-alz                              # the title
uv run pytest -q                            # tests
```

Some tests check the size of the current art (title 98×12, `mode = "random"`, pictures of the four effects).
If you change sizes or formats, update `tests/test_tui.py` as well (`test_assets_are_read_from_files`, `test_start_screen`, `test_each_effect_moves`).
