# SurfaceScout

Authorized, passive-first external asset inventory and change detection.

## Safety contract
- Passive sources and local-file analysis are the default.
- No port scanning, exploitation, credential testing, or arbitrary HTTP probing in this initial release.
- Future active checks require explicit authorization scope, deny lists, bounded request budgets, DNS/IP and redirect revalidation, and audit logging.

## Status
Initial implementation is being developed on a review branch. Not production-ready.
