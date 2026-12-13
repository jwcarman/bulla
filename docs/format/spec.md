!!! info "The design and format specification"
    This page publishes Bulla's design specification verbatim, from
    [`docs/superpowers/specs/2026-12-12-bulla-design.md`](https://github.com/jwcarman/bulla/blob/main/docs/superpowers/specs/2026-12-12-bulla-design.md).
    **§6 (byte format) is normative**; the rest is the design it serves. Where any other page
    on this site and the specification differ, the specification wins.

!!! warning "Frozen for headerVersion 1 / dataVersion 1"
    The byte format in §6 and the signature format in §9 are **frozen for `headerVersion` 1 /
    `dataVersion` 1**, and the [test vectors](vectors.md) pin them byte for byte. Envelopes
    in this format will open in every future release. Any change to a layout, label,
    derivation or limit is a new format version, called out in the
    [changelog](https://github.com/jwcarman/bulla/blob/main/CHANGELOG.md), and every older
    version keeps reading.

--8<-- "docs/superpowers/specs/2026-12-12-bulla-design.md"
