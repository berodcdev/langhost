# Recording the langhost demo GIF

The README references `docs/demo.gif`. To produce it from a real terminal:

## Option A — asciinema + agg (recommended, smallest size)

```bash
# Install once
cargo install agg            # or: brew install agg
pipx install .

# Record (terminal at ~140 columns for best table rendering)
asciinema rec docs/demo.cast -c "langhost --demo"

# Convert to GIF
agg docs/demo.cast docs/demo.gif --speed 1.0 --theme monokai
```

## Option B — terminalizer

```bash
npm install -g terminalizer
terminalizer record demo -c "langhost --demo"
terminalizer render demo.yml -o docs/demo.gif
```

## Tips

- Run in a terminal with **at least 140 columns** so the host table fits on one line.
- Use a dark theme (the rich output is color-tuned for dark backgrounds).
- `langhost --demo` has built-in pacing (~3s total) so no need to speed up.
- To include a header, prepend a title command:
  ```bash
  asciinema rec docs/demo.cast -c "echo 'langhost v0.2.0 — demo' && langhost --demo"
  ```
