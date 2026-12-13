# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Changes to the envelope byte format are always called out separately, with the format
version they introduce.

## [Unreleased]

### Changed

- Specification clarified, no format change: a signed envelope whose signer is not
  configured, is forbidden, or whose configured scheme is not the header's `sigAlg` is refused
  before any backend call (invariant 6, §6.4), except by the attest-open of `attest` and
  `migrate`. The core now does this; it used to look the signer up only after the header MAC.
  Also spelled out: the 128 KiB header limit is the container's `bytes32` header length.
