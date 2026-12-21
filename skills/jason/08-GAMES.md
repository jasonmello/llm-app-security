# 08 — Games

Load this for a game in any engine, next to 01 and 02. If its server matches
the signs of [10](10-BACKEND.md) (another language, GraphQL, WebSocket, gRPC,
queues), load that too; if it ships to phones, [09](09-MOBILE.md) too.

**One question decides most findings: who loses if a player lies?** The game
client runs on the player's machine, so everything it sends can be changed.
That matters when it reaches other players, a shared ranking, or anything
bought with money. It does not matter in a game played alone and offline.

Defensive scope: say what the server must check. Do not write cheats, memory
editors, packet tools or bypasses, not even as proof.

## 1. Recon for games

Add to `architecture.md`:

- **Mode**: offline single player, online with shared state (rankings,
  trading, cloud save), or multiplayer. Peer-hosted ("listen server"),
  dedicated server, or relay.
- **Authority table**: for each value that matters (position, health, damage,
  inventory, currency, cooldown, random draws, match result), who decides it.
  "Client" next to a shared value is a candidate finding.
- **Entry points**: every remote call a client can trigger, plus the HTTP
  backend, save and mod loading, chat, lobby and matchmaking.

```bash
# Godot: remote calls, object decoding, runtime loading, unencrypted transport
grep -rnE '@rpc|rpc_config|get_remote_sender_id|allow_object_decoding|get_var\(|bytes_to_var_with_objects|str_to_var|load_resource_pack|ResourceLoader\.load|OS\.execute|create_client|create_server' --include='*.gd' --include='*.cs' .
# Unity (Netcode, Mirror, Photon), saves and prefs
grep -rnE '\[(Rpc|ServerRpc|Command|PunRPC)|RequireOwnership|requiresAuthority|SenderClientId|BinaryFormatter|PlayerPrefs|Assembly\.Load' --include='*.cs' .
# Unreal
grep -rnE 'UFUNCTION\([^)]*Server|WithValidation|_Validate|HasAuthority|DOREPLIFETIME' --include='*.h' --include='*.cpp' .
# Roblox
grep -rnE 'OnServerEvent|OnServerInvoke|RemoteEvent|RemoteFunction|loadstring|ProcessReceipt|require\([0-9]+' --include='*.lua' --include='*.luau' .
```

Unreal Blueprints, Unity scenes and other binary assets are not readable this
way: list them under "What I did not check".

## 2. The server decides (`game-integrity`)

The client sends **what the player tried to do** (move left, use item 12 on
target 7). The server works out the result from its own state.

- **Results sent by the client**: `add_coins(amount)`, `take_damage(target, 9999)`,
  `set_position(pos)`, `match_won()`. Fix: replace the result with the intent;
  the server checks distance, line of sight, ammo, cost, cooldown and turn.
- **Sender not checked**: a remote call that takes a player ID as an argument
  lets anyone act as someone else. Take the identity from the connection:

  | Engine | Callable by any client when | Who sent it |
  |---|---|---|
  | Godot | `@rpc("any_peer")` | `multiplayer.get_remote_sender_id()`, compared with the player ID the server stored for that character |
  | Unity Netcode | `[Rpc(SendTo.Server)]`: `RequireOwnership` is **false** by default | `rpcParams.Receive.SenderClientId` |
  | Unreal | any `Server` function on an actor the client owns; check it in `_Validate` and in the body | the owning connection, never a parameter |
  | Roblox | every `OnServerEvent` / `OnServerInvoke` | the first argument (`player`), filled in by the engine |

  Godot's default `@rpc` mode is `authority`: only the peer that owns the node
  may call it. Find out who that is (`set_multiplayer_authority`). Owned by the
  server, it is fine. Owned by the player's client, which is common, that client
  may call it **on the server**: `@rpc("authority") func set_health(value)` then
  lets players set their own health. Keep state on a node the server owns and
  only the input on a node the client owns.
- **Types and ranges**: remote arguments can be any type, `NaN`, infinity,
  negative or huge. Check type, finiteness and range before use. In Roblox,
  the arguments after `player` are entirely the client's choice.
- **Random draws and timers**: loot, crits, card shuffles and cooldowns
  computed on the client, or from a seed the client knows. Draw on the server.
  Paid draws also need a cryptographic random source.
- **Races**: two parallel purchases, trades or pickups that duplicate an item.
  Change balance and inventory in one transaction with a condition (02 §9).
  Trades lock both sides and are confirmed again after any change.
- **Hidden information sent to everyone**: opponents' cards, positions behind
  fog or walls, unrevealed loot. Hiding it in the interface does not help: the
  client already has it. Send each player only what they may know.
- **Peer-hosted matches**: the host is a player and can change anything. Fine
  among friends; do not feed rankings or paid rewards from a hosted match.

## 3. Rankings and rewards

- **Score posted by the client** (`POST /score {score: 999999}`): check the
  login, tie the score to a match the server opened, reject impossible values
  (time played, maximum per second) and accept each match ID once.
- A **secret in the client that signs the score** is not a fix: it ships with
  the game and can be read. Do not accept it as a mitigation.
- Rewards (daily bonus, ad watched, achievement, referral): granted once,
  enforced by a unique key on the server, using the server's clock. For
  rewarded ads use the ad network's server-side callback and verify its signature.
- **Backend services** (PlayFab, Firebase, Supabase, Nakama, Steam): client
  permission to write statistics, currency or inventory directly is the same
  flaw. Check rules and dashboard settings (owner check). Developer or
  publisher keys (PlayFab secret key, Steam Web API publisher key) in the
  client are `secrets`, critical.

## 4. In-game purchases (`payments`)

The device saying "purchase completed" is a claim. The server confirms it
with the store before granting anything.

- **Google Play**: call `purchases.products.get` or
  `purchases.subscriptionsv2.get`; grant only in state `PURCHASED` (not
  `PENDING`); store `purchaseToken` under a unique key so it is used once;
  compare `obfuscatedAccountId` with the logged-in account when set; claw back
  with the Voided Purchases API.
- **App Store**: verify the signed transaction (JWS) with Apple's App Store
  Server Library or read it from the App Store Server API; check bundle ID,
  product ID and environment; use `transactionId` once; compare
  `appAccountToken`; handle refund notifications. `verifyReceipt` is
  deprecated: still using it is a low, not a hole.
- **Roblox**: grant inside `ProcessReceipt`, record `PurchaseId`, and return
  `PurchaseGranted` only after the save succeeds.
- **Every store**: the product and quantity come from the store's answer, not
  from the client's request. Sandbox purchases do not grant in production.
- No backend? Then a purchase can be faked on that device. For a one-time
  unlock in an offline game this is an accepted loss: report as info. For
  currency spent online it is high.

## 5. Saves, mods and content that runs code (`injection`)

A save the player edits for their own offline game is fine. A file that
**runs code when loaded** is not, because players download saves, mods and
levels from other people.

- **Godot**: `FileAccess.get_var(true)`, `bytes_to_var_with_objects()` and
  `allow_object_decoding = true` decode objects that can contain code; so do
  `.tres`, `.res` and `.tscn` files, which can carry scripts. Fix: JSON or
  `get_var()` without objects, then check every field. `ConfigFile` and
  `str_to_var` on downloaded files deserve the same suspicion (inferred).
- **Unity / C#**: `BinaryFormatter`, `NetDataContractSerializer`,
  `LosFormatter`, or Json.NET with `TypeNameHandling` other than `None`.
  Microsoft states `BinaryFormatter` cannot be made secure, and it throws from
  .NET 9 on. Fix: `JsonUtility` or `System.Text.Json` into a fixed type.
- **Lua, Python, JavaScript mods**: `loadstring`, `load`, `pickle`, `eval`
  with full access to the system. Either give mods a sandbox without file,
  process and network access, or say clearly that a mod is a program and load
  it only when the player asked for it.
- **Mod packs** (`load_resource_pack`, asset bundles, `.pak`): can replace the
  game's own scripts. Never fetch them automatically from a server or from
  another player.
- **Paths inside packages**: level or mod archives with `../` entries write
  outside the folder. Resolve the final path and check it stays inside.
- **Text from players** (names, chat, signs) shown with rich text: BBCode in
  Godot's `RichTextLabel`, TextMeshPro tags, HTML in web games. Escape it.
- **Cloud save**: the server checks owner, size and version, and never reads
  currency or paid items from the uploaded file.

## 6. Network and player safety

- Limits per connection: messages per second, message size, objects spawned,
  rooms created. One client must not be able to stop the match for others.
- Room codes: long enough not to be guessed, with a limit on attempts.
- Join tickets: signed by the backend, short-lived, tied to the player and
  the match, checked by the game server. Without one the server cannot tell
  which account is playing: medium when results count for an account.
- Traffic with login tokens or chat goes over TLS or DTLS (high for tokens). In
  Godot, ENet is plain text unless DTLS is set up; with only movement on it,
  that is hardening.
- Players' IP addresses are visible to each other in peer-to-peer games: use a
  relay or tell the owner.
- Chat, names and user-made content: report, block and mute exist, and admin
  or moderator commands check the role on the server. Games aimed at children
  add legal duties: name it as an owner check, do not give legal advice.
- Debug consoles, cheat commands and test servers left in the release build:
  high if they work online, info if offline.

## Severity

| Situation | Severity |
|---|---|
| File from another person runs code on the player's machine | critical |
| Free paid currency or items that keep value online | high; critical when they can be cashed out or traded for money |
| One player acts as another, robs them, or kills or heals at will (damage, health or position chosen by the client) | high online |
| Fake ranking, win or online progress | high with prizes or paid play, medium otherwise |
| Seeing hidden information in competitive play | medium |
| One client can crash or freeze a shared match | medium |

**Not findings**: editable save, memory or files in an offline single-player
game; `any_peer` on a call that checks sender and values; client prediction
that the server corrects; missing anti-cheat, obfuscation or root detection
(hardening at most: they slow people down and fix nothing in this list);
cosmetic effects decided by the client.
