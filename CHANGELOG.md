# Changelog

## 0.1.0 (unreleased)

The first version of Naisho: a self-hostable, invitation-only messenger for closed groups, end-to-end encrypted.

### New

- **Chats and groups** encrypted with MLS; Markdown with maths; images (metadata stripped) and files with resumable uploads.
- **Invitations, in-person trust and unanimous group adds**: you only reach people you have met, and a group admits only someone every member trusts.
- **Several devices per account**, each added with your password and a code from a device you already have.
- **OPAQUE login** and the **Jericho Option**: a duress password that destroys the account everywhere.
- **Retention**: messages and attachments expire, 30 days by default, set by the admin.
- **Self-hosting** with Docker Compose, behind Caddy or Traefik.
