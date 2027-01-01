# Agent guidance

- When verifying, establish a single owner location for each trust decision. Never independently re-derive signing keys, certificates, canonicalized values, or other aspects of the signature that are already handled. If the API does not allow for passing this information to where it's needed, stop and change the API.
- Never enable SHA-1 for signing, including external signing, reference digests, and XAdES certificate and policy digests. Allow SHA-1 only when a caller explicitly configures a verifier to validate old signatures. Test that behavior with existing signed fixtures.
- Keep XAdES-specific documentation and implementation details in `signxml/xades/`. Do not add them to parent classes or modules.
- Do not edit `Changes.rst`; it is generated automatically by the release machinery.
- Do not customize Sphinx autodoc configuration or directives to list individual symbols or member lists. All autodoc configuration must be generic.
- Public APIs must be documented. Private modules, classes, and helper functions must use an underscore prefix.
- Do not use `__all__` to control which symbols get exported.
