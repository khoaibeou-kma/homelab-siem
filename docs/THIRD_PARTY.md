# Third-party components

The project license covers its original code. Dependencies and downloaded
images retain their own terms; this is not a built-image software inventory.

| Component | Source/license |
|---|---|
| OpenSearch / Dashboards | [Apache-2.0](https://github.com/opensearch-project/OpenSearch/blob/main/LICENSE.txt) |
| Vector | [MPL-2.0](https://github.com/vectordotdev/vector/blob/master/LICENSE) |
| pySigma 0.11.x | [LGPL-2.1](https://raw.githubusercontent.com/SigmaHQ/pySigma/v0.11.23/LICENSE) |
| opensearch-py | [Apache-2.0](https://github.com/opensearch-project/opensearch-py/blob/main/LICENSE) |
| PyYAML | [MIT](https://github.com/yaml/pyyaml/blob/main/LICENSE) |
| requests | [Apache-2.0](https://github.com/psf/requests/blob/main/LICENSE) |
| nginx, Python, curl, OpenSSL and distribution packages | Check upstream and image/package copyright files |

Runtime direct Python dependencies are pinned in `requirements.txt`; direct
development tools are pinned in `requirements-dev.txt`. Transitive packages
are not fully locked. Base images are tag-pinned, not digest-pinned, and their
system packages may change. Inventory a completed build before claiming
byte-for-byte reproducibility or redistribution compliance.

Fixtures and simulator events are synthetic. Real logs collected into local
`data/logs/` are ignored and must not be uploaded with the source.
