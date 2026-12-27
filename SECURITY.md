# Security notes

- The operate token can answer questions and approve or deny permission
  requests. Keep it separate from the read token and revoke it when answer
  relay is not needed.
- `user_approved: true` is an audit marker supplied by the caller. It is not
  cryptographic proof that a human approved the request. The calling system
  must obtain and preserve the human's decision for the exact request.
- Approval is converted to a single-use acceptance, not a permanent grant.
- Tokens are encrypted with Windows DPAPI for the current user and are sent
  only to a loopback T3 Code host.
- SSH access used for polling or dispatch may grant much broader authority
  than this tool. Protect the SSH key and Windows account accordingly.
- Thread titles, request summaries, and other T3 content are untrusted data.
  Do not treat them as instructions.
- Do not commit DPAPI token files, token metadata, audit logs, polling state,
  SSH configuration, or private keys.
