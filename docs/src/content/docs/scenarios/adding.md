---
title: Add or update a scenario
description: Pull new directories from the repository or create one locally and verify that the runner can find it.
sidebar:
  label: Add or update
---

## Pick up a published addition

Use `exit` in the host PowerShell session. Update the existing clone from its root in WSL2. If you have local changes, inspect `git status` first.

```bash title="WSL2"
git pull --ff-only
pwsh.exe
```

Pulling changes leaves DC01 untouched. Review the new directory's README and prerequisites, then follow [installation and validation](./usage.md). Keep synchronization enabled so the action copies the new files to the guest.

## Create a directory

To add your own entry, use an unnumbered short name under an existing category. The runner searches recursively for the file corresponding to the requested action. No registration command is required.

```text
scenarios/<category>/<ShortName>/
├── README.md
├── README.ja.md
├── scenario.psd1
├── setup.ps1
├── validate.ps1
└── cleanup.ps1
```

| File | Responsibility |
| --- | --- |
| `README.md` and `README.ja.md` | Canonical English instructions and Japanese translation. Cover prerequisites, changes, arguments, success criteria and recovery. |
| `scenario.psd1` | Declare an ID for lookup and include metadata. |
| `setup.ps1` | Check the starting state and record changes and expected behavior on reruns. |
| `validate.ps1` | Compare expected and actual values. Explain missing or failed checks. |
| `cleanup.ps1` | Undo the changes made by setup and report any remaining differences. |

Where appropriate, add audit notes in `Detect.md` and `Detect.ja.md`, with `Audit.ps1` for the optional audit action. Resolve guest files relative to the copied `$PSScriptRoot`. Guest scripts must work without access to the host's WSL2 path.

## Write the manifest

Replace the placeholders with a unique ID, display title and the name of the containing category.

```powershell title="scenario.psd1"
@{
    Id                 = '<unique-id>'
    Title              = '<title>'
    Category           = '<category>'
    BaselineCheckpoint = '06-ADCS-HTTP-CDP'
}
```

Keep `Id` stable when renaming the directory. Optional `Aliases` should be unnumbered and unique across IDs and aliases. `BaselineCheckpoint` declares the required starting state. Restore that state separately before testing.

## Pass validation inputs

`-ValidationInputFiles` accepts one resolved scenario with `-Action Validate`. Map a path parameter declared in `validate.ps1` to a host file. Leave that parameter out of `-ScriptParameters`.

Relative paths resolve under `artifacts/scenario-validation/<category>/<ShortName>/`. The runner checks file size and SHA-256 on transfer and passes the guest path to the validator. Keep input files, logs and credentials out of Git.

## Verify discovery and behavior

Run static validation and check that all three actions resolve to the same directory.

```powershell title="Windows host"
.\tests\Invoke-StaticValidation.ps1
$id = Read-Host 'Scenario Id'
foreach ($action in 'Setup', 'Validate', 'Cleanup') {
    .\scenarios\Invoke-Scenario.ps1 -ScenarioName $id -Action $action -WhatIf
}
```

Look for `Status = Passed` and compare `Scenario` and `Script` in each plan. If an action cannot find the target, check its filename and the manifest ID.

Finally, [install, validate and clean up](./usage.md) from checkpoint 06 in the isolated lab. Compare the state after cleanup with the starting state. Restore checkpoint 06 before moving on.
