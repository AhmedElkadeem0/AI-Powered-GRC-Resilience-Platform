# Design decisions

**Simple parts.** One FastAPI service, one SQLite file, and a screen of three plain files, like Blue. The proposal named PostgreSQL, ChromaDB and Streamlit. One small synthetic company does not need a database server, and fewer parts are easier to run and defend. The report must state this change.

**Team code is copied, not edited.** The files in `team/` carry checksums, and their own tests run in `check.sh`. Only `grc/team.py` imports them. The rules for accepting findings and incidents are therefore exactly the ones the team tested, and later team versions can be compared.

**Standalone and integrated.** In standalone mode, sample evidence vouches for sample messages. In integrated mode it is switched off, so it can never support a real report. The samples travel through the same HTTP endpoints that Red and Blue will use.

**Logins.** The name in the log comes from the token, never from the request. Only a fingerprint of the token is stored. A fast hash is enough because tokens are 32 random bytes. Names are never reused, so an old entry cannot point to a new person. Red and Blue have service tokens that work only on their own endpoint and open no screen.

**Roles list only rights that exist.** Later steps add rights, such as signing a risk acceptance, together with the feature.

**Mapping by duty, not by similar words.** Each requirement is reduced to duties, scope and times, and two requirements are compared on those. Word patterns recognise the duties, so every proposal can be explained and repeated, but unfamiliar wording is missed. The SRS forbids relying only on similarity or keyword overlap. That is why every link shows the compared parts and exact quotes, and counts only after a person decides.

**Proposals are computed, decisions are stored.** A proposal is worked out again on each view. A decision keeps the proposal the person saw, their reason and their name, and is never overwritten. If the proposal later changes, the screen says so.

**Conflicts go to the CISO.** The platform describes one case in which both rules cannot be met, shows both citations and possible exceptions, and never chooses.

**Uploaded files are untrusted.** They are read in a separate process with limits on memory and time, and nothing is sent outside.

**Activity log.** A change to an asset or login and its entry are saved in one transaction. Each entry carries the hash of the one before it, and the database refuses to change or delete entries.

**Assets.** An editor must send the version they saw, so two people cannot silently overwrite each other. Every change needs a reason. Two assets cannot share an address, because Blue identifies machines by address. Owners are roles, not people. Owner and purpose are not published to Red and Blue, because the contract does not list them.

**Screen.** Text from Red and Blue is inserted only as text, and the page may contact only its own server.
