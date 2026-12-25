# 2.0.1

* Fix security issue related to authentication

# 2.0.0

For Geometry Dash 2.209, Argon has been changed to be a *mod* instead of a plain C++ dependency, which simplifies updating by a lot. This update also redesigned the API, added more features like Discord linking and a website for managing your account.

Some other notable changes:
* `/v1/` routes are now **deprecated**. Client-side routes will stay working for the foreseeable future, so 2.2081 still works. Server-side v1 routes will be removed and mods must migrate to v2 as soon as possible.
* "Strong" auth is no longer a concept on Argon's side - instead it's now up to the mod developer. Argon always returns user ID and username in the validate endpoint, so it's fine to just use those as ground truth.
* Tokens returned by `startAuth` are short lived, and must not be stored or cached. They are valid for verification for a short period of time until they expire.
* More things are properly thread safe and more things are overridable
* Token is no longer stored locally in plaintext (security by obscurity, meh)

# 1.5.1

* Add support for GDPS switcher / Server API mod, Argon will now correctly use GDPS endpoints when connected to a GDPS via these mods

# 1.5.0

* Add support for account verification through the "Custom" profile field, as a fallback if message verification fails. This was added primarily because RobTop recently made comment bans affect messages too, causing comment banned users to be unable to obtain an Argon token.
* Make `startAuth` fully thread-safe on its own without requiring extra effort from the user

# 1.4.9

* Fix rare crash due to `initConfigLock` being called too late if a mod spawned `startAuth` in `$on_mod(Loaded)` or another early place

# 1.4.8

* Check if the user has the auth bot account blocked upon auth failure, and return a special message

# 1.4.7

* Make `getGameAccountData` print a warning instead of crashing when called off main thread

# 1.4.6

* Fix use after free bug that caused auth failures

# 1.4.5

* Actually fix early load crashing on MacOS (I even tested!)

# 1.4.4

* Add `queueInMainThread` to main thread ID assignment, fixing crash if your mod is early load

# 1.4.3

* Fix incorrect URL offsets on Android causing verification failure

# 1.4.2

* Fix Android builds by @hiimjasmine00 in #7

# 1.4.1

* Fix compilation on MSVC
* Use lower priority for the mod load listeners

# 1.4.0

* API slightly changed to be async-friendly
* Internals rewritten for much cleaner code

# 1.3.1

* Add some helper functions to check if the user is signed into a GD account and if any auth tokens are already cached

# 1.3.0

* Enforce strict thread safety, argon will now return errors in some functions when not invoked from main thread. See README for more details.
* Fix some internal thread safety bugs
* Fix a bug in task API that would start auth even if not logged into an account
* Include the mod version in telemetry

# 1.2.1

* Add automatic troubleshooter for account issues (invalid credentials, sent message limit). Now instead of "generic error", users will see a better error message telling them how to fix the issue.

# 1.2.0

* Add new task-based API for obtaining auth tokens, thanks [camila314](https://github.com/camila314/)!

# 1.1.9

* Fix not building on MSVC (#4, fixes #2), thanks [Prevter](https://github.com/Prevter)!

# 1.1.8

* Hopefully fix local MacOS building

# 1.1.7

* Fix crash when startAuth is invoked with a `Ref` in captures or anything else that's not thread safe to destruct

# 1.1.6

* Fix builds without precompiled headers (#3)
* Fix Debug builds on Windows (#3)

# 1.1.5

* Fix exception being thrown when error message is greater than 125 characters (oops)

# 1.1.4

* Fix `argon::setCertVerification(false)` not actually doing anything :p
* Improve error messages (again!)

# 1.1.3

* Improve error messages further
* Add a way to disable SSL certificate verification for web requests

# 1.1.2

* Slightly improve error messages
* Fix issues on Amazon Store version of GD

# 1.1.1

* Make library usable without precompiled headers

# 1.1.0

* Now return an error if a mod tries to perform auth multiple times at once with the same account
* Bump asp, hopefully should not cause compile issues on MSVC now
* Use a different internal mutex structure

# 1.0.1

Improve iOS support
