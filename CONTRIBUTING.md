# Contributing

Bug reports are the most useful contribution, above all a change that weakens a check and comes back clean,
or a harmless change that comes back red. If a wrong "clean" could be used to hide something, report it
[privately](SECURITY.md) instead.

## Run the tests

```sh
python -m unittest discover -s tests -t .
RATTLE_SRC=/path/to/rattle python -m unittest discover -s tests -t .   # adds the upstream corpus and real mutations
```

## Keep to these

- Standard library only, Python 3.10 or newer.
- Every fix comes with a test that fails without it.
- Every Rattle rule cites the upstream document it comes from.
- Input that can't be read is reported, never treated as clean.
