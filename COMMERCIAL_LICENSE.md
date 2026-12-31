# Commercial & Government Licensing — SHIELD-Prime

This page describes possible commercial arrangements. It is not a signed license agreement or a statement that SHIELD-Prime is certified for a regulated or classified environment. The parties must set the actual rights and scope in a written commercial agreement.

## Who needs a commercial license

Use by a commercial entity, bank or FinTech, managed security provider, government body, or other public-sector organization requires a separate paid commercial license. Private individual and non-commercial research use is available under the [PolyForm Noncommercial License 1.0.0](LICENSE).

## Possible delivery models

The preferred starting point is a paid, time-limited pilot on a defined, non-critical environment. If the customer approves a production deployment after its own review, the purchase can be structured as a perpetual on-premises license for a named organization or site, with an explicit endpoint limit and release scope.

A perpetual license can include a stated period of security updates and support. Any renewal, support hours, response targets, and custom work must be agreed separately. The agreement can grant ongoing use of the last covered release after the update and support term ends; without renewal, no later updates or support are provided unless the agreement says otherwise.

A fixed-version license without updates or support can also be agreed for customers who will maintain the deployment themselves. It should not be treated as a supported or maintained security product after the delivered version.

For customers who need ongoing deployment and support, a reseller or security integrator can contract for the license and take responsibility for the agreed customer-facing services.

## Current product scope and boundaries

- The current Hub and `--live-linux` workflow target Linux. The live host sensor uses periodic user-space polling. The repository contains companion CO-RE eBPF source, but the CLI does not load it automatically; eBPF deployment is not included by default.
- Current Linux release binaries target Debian and Ubuntu on `x86_64` and `aarch64`. Confirm compatibility with the customer's exact OS image and workload during evaluation.
- Supported outputs and integrations are limited to the formats documented in the README. Custom SIEM/SOAR connectors, air-gapped packaging, training, installation, and other engineering work require separate scope and acceptance criteria.
- Standardized cryptographic algorithms and successful tests do not constitute FIPS 140-3 validation, a regulatory certification, or approval for classified systems.
- SHIELD-Prime is not represented as preventing all compromise, detecting every attack, or replacing an EDR, SIEM, SOC, or incident-response capability.

## What the written agreement must specify

Each quote and agreement should state the licensee, sites and endpoint limit, permitted deployment, licensed release, update term, support hours and response targets, installation and integration work, acceptance criteria, fees, and any exclusions. No unlimited support, 24/7 SLA, custom integration, or eBPF deployment is included unless it is expressly written into the agreement.

## Contact

- **GitHub:** <https://github.com/vlasenkofedor/shield>
- **Maintainer:** Fedor Vlasenko
