# Process attribution for the installed MacState policy

An operator wants to see the process behind a change to `/Library/Application Support/MacState/state/managed.json` and distinguish that operation from the daemon's subsequent repair.

Add a separate signed Xcode scheme for macOS 13+. It shares the SwiftUI app, opens on file activity and includes an opt-in Endpoint Security system extension. The existing MacState scheme remains usable without restricted entitlements.

Filter notification events to this one path inside ES and check the path again before keeping any data. Support writes, truncation, creation, replacement, rename away, removal, permission and ownership changes. Keep only the latest 100 operations in memory with time, operation, executable name and PID. No file data, command lines, other paths, authorization decisions or remote reporting. XPC authenticates the signed peers and checks the installed operator UID. There is no interface to change the target.

Only claim active monitoring after subscription succeeds. Show approval, reboot, Full Disk Access and connection failures separately. A signed live check should show chmod followed by the installed daemon's rename. These are process observations with possible gaps, independent of the existing policy and verification history.
