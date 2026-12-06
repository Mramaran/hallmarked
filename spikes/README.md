# Spikes (throwaway investigation code)

Scripts here answer one question each about the released OpenMinion SDK. They are not
part of the `hallmarked` package, are not collected by the test suite, and may be deleted
once their answers are in `RESULTS.md`.

Run a spike from the `hallmarked/` folder in its own environment, so Hallmarked's own
dependencies stay unchanged:

    uv run --no-project --with openminion==0.1.25 --with-editable ./ python spikes/<script>.py

Every recorded output is passed through `spikes/scrub.py`, which masks API keys and tokens.
