# sc-agent

Little Swift MacOS SSH agent, serving an `ecdsa-sha2-nistp384` key from the Secure Enclave.

## Warning

Written primarily by GPT-6.1 models.

A small Swift `IdentityAgent` that advertises one existing CryptoTokenKit identity
as **`ecdsa-sha2-nistp384`** and signs through Apple's Security framework. It does
not export the private key, generate production keys, or invoke `sc_auth`.

## Instal and run

### 1. Install and select a key

```sh
mkdir -p "$HOME/.local/bin" "$HOME/.ssh/sc-agent" "$HOME/Library/LaunchAgents"
chmod -N "$HOME/.ssh/sc-agent"  # Remove ACLs only from this dedicated directory
chmod 700 "$HOME/.ssh/sc-agent"
swiftc -O sc-agent.swift -o "$HOME/.local/bin/sc-agent"
"$HOME/.local/bin/sc-agent" --list
```

If you need a new key, create one first:

```sh
sc_auth create-ctk-identity -l ssh-p384 -k p-384-ne -t bio
"$HOME/.local/bin/sc-agent" --list
```

### 2. Create the LaunchAgent

Save the following as `~/Library/LaunchAgents/local.sc-agent.plist`.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>local.sc-agent</string>

    <key>ProgramArguments</key>
    <array>
        <string>/Users/YOURNAME/.local/bin/sc-agent</string>
        <string>--key</string>
        <string>SHA256:YOUR_FINGERPRINT</string>
        <string>--socket</string>
        <string>/Users/YOURNAME/.ssh/sc-agent/agent.sock</string>
    </array>

    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>10</integer>
</dict>
</plist>
```

### 3. Load and test

Stop any manually running agent using the same socket first. Run these commands
as your normal user:

```sh
plutil -lint "$HOME/Library/LaunchAgents/local.sc-agent.plist"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.sc-agent.plist"
launchctl print "gui/$(id -u)/local.sc-agent"
```

Export the public key:

```sh
SSH_AUTH_SOCK="$HOME/.ssh/sc-agent/agent.sock" ssh-add -L > "$HOME/.ssh/sc-agent.pub"
```

Example SSH config:

```sshconfig
Host my-server
    IdentityAgent /Users/YOURNAME/.ssh/sc-agent/agent.sock
    IdentityFile ~/.ssh/sc-agent.pub
    IdentitiesOnly yes
    ForwardAgent no
```

### Manage the service

```sh
# Status and logs
launchctl print "gui/$(id -u)/local.sc-agent"
log stream --level default --predicate 'subsystem == "local.sc-agent"'
# Recent history
log show --last 1h --predicate 'subsystem == "local.sc-agent"'

# Restart immediately
launchctl kickstart -k "gui/$(id -u)/local.sc-agent"

# Stop and unload (also use before changing the plist or replacing the binary)
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.sc-agent.plist"

# Load again after changes
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.sc-agent.plist"
```

