# Endpoint Security Implementation Plan

> **For agentic workers** use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task by task.

**Goal** Show which process changed the installed managed file.

**Architecture** A signed system extension observes one literal path and provides a bounded snapshot over authenticated XPC. A separate host target shares the existing policy view and adds a file activity tab.

**Tech Stack** Swift 5.9, XCTest, SwiftUI, EndpointSecurity, SystemExtensions, NSXPCConnection and Xcode.

**Spec** [Process attribution](../specs/2026-12-22-endpoint-security-design.md)

## Global Constraints

- Keep macOS 13 as the minimum and the ordinary MacState scheme independent of restricted signing.
- Use only NOTIFY events for the installed managed.json. No remote reporting, command lines, file data or user-selected paths.
- Keep at most 100 records in memory and restrict readers to the signed host running as the installed operator.

## Review Focus

- An atomic replacement has a temporary source and a matching destination.
- A truncated or similar path must never be attributed to the target.
- A client without Full Disk Access must remain visibly inactive.
- A caller with the wrong UID or signing identity must receive no records.
- An extension at the wrong bundle path or missing entitlements must fail packaging checks.

## Tasks

- [x] Add MacStateMonitorTests to Package.swift and run `swift test --filter MacStateMonitorTests` before implementation. Test rename in both directions, exact matching, process redaction and eviction.
- [x] Implement the event projection and snapshot in Sources/MacStateMonitor. Run the focused tests again.
- [x] Test errors, retry and operator checks. Implement the ES subscription and Endpoint/main.swift listener. Ensure filter failures prevent subscription.
- [x] Add both Xcode targets and the shared scheme. Implement the activation delegate and activity UI in App. Check the embedded product with scripts/verify-endpoint.sh.
- [x] Run all package tests and both Xcode schemes. Document activation and the live check in docs/ENDPOINT_SECURITY.md. Record build results and provisioning limitations in docs/VALIDATION.md.
- [ ] After provisioning, check signed entitlements, activate with macOS approval and verify the live permission change and daemon replacement.
