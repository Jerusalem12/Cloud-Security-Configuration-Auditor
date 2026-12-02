# Snapshot format

JSON object with five required arrays. Each resource has a unique nonempty string ID within its collection. Booleans must be JSON true or false. Empty arrays mean the caller explicitly reports no resources in that collection; the tool cannot verify completeness.

- buckets: id, block_public_acls, ignore_public_acls, block_public_policy, restrict_public_buckets, encrypted.
- iam_users: id, mfa.
- security_groups: id, ingress (array of objects with protocol tcp/udp/all, integer from_port/to_port 0–65535, canonical IPv4 or IPv6 cidr).
- trails: id, logging.
- volumes: id, encrypted.

The encryption flags represent the snapshot producer's assessment, not direct AWS API fields. For protocol all, port values are ignored by the audit rule. See the synthetic example for a complete snapshot.
