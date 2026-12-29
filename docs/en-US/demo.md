# Walk through WardFinch

[Home](../../README.md) · [Offline tour](../wardfinch-preview.html#en-US/brief) · [First inspection](quick-start.md)

## Demonstrate an investigation offline

Open `docs/wardfinch-preview.html` in a browser and choose English. To share the offline version, build the design archive with `python scripts/build_design_kit.py` and Pandoc. Extract `dist/WardFinch-Design-Kit.zip` and open `WardFinch/index.html`. The tour uses synthetic screenshots and sends no commands.

1. **Operations Brief** answers two questions. Are scheduled checks running, and which security risks need attention? Point out the difference between an incomplete inspection and a healthy result.
2. **Security coverage** shows the hosts and evidence sources behind the summary. Open a sign-in investigation. Explain the failed and successful authentication records, later permission change and any missing timestamps. These observations alone cannot establish a compromise.
3. **Host baselines and listeners** show changes against previous observations. Explain that restoring a comparison reference leaves host files untouched. A listener count cannot show internet reachability.
4. **Risk tracking** records ownership, review decisions and verification. Show the bilingual report and change the interface language. Historical evidence stays attached to its original revision.

## Run a live read-only pilot

Use a verified [Center installer](installation.md), a separate licensed environment, one authorized Linux test host and a read-only account. Confirm the SSH host key independently. Leave remote writes disabled. Run one manual inspection, confirm an expected result or explain a missing source, then wait for a scheduled inspection to verify automation.

Use only synthetic notifications and approved destinations. Keep customer logs, activation codes, credentials and production identifiers out of recordings. If a change workflow is required, arrange a separate isolated pilot with a registered operation and one independent administrator. Stop on any uncertain result and document the observed state before further action.
