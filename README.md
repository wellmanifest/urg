# wellmanifest/urg

Uniform Resource Gap (URG): a versioned, addressable record of something that is
not known yet, and of the evidence that would settle it.

Status: experimental. Records can still change between alpha versions.

- [Specification](docs/SPEC.md)
- [Reference implementation](standard/reference.py), Python standard library only
- [JSON Schemas](schemas) and [examples](examples)

Run the tests with `python3 -m unittest discover -s tests`. The schema tests also need
the `jsonschema` package and are skipped without it.

URG reuses existing standards and adds no new URI scheme:

- `urn:uritime:gap:<id>` names a gap.
- [URT](https://github.com/uritime/urt) (`urt:v1:…`) names time.
- [Scope](https://github.com/wellmanifest/scope) (`scope://…`) names the project a gap belongs to.

A URG record is data. It grants no authority and starts no work.
