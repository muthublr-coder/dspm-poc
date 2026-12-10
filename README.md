# DSPM Proof of Concept - complete package

| Folder | What is inside |
| --- | --- |
| `dspm-platform/` | All the code. This is the folder to deploy and to push to GitHub. |
| `docs/` | The Word project document (overview, every command, full source, results) and the architecture diagram. |
| `extras/` | `DSPM_echo_commands.txt`: paste-ready echo commands that rebuild every file on a server that has no file upload. |

## Deploy on a new Ubuntu or Debian machine
    cd dspm-platform
    bash deploy.sh --demo

See `dspm-platform/README.md` for the command list. Never commit the `.env` file that deploy.sh creates.

## Note on the Word document
The document was written before the person-name filter fix was confirmed. Its results table still lists
wipo_patent_information.pdf as High 72 (false alarm); after the fix on the server it is Low 29 with no findings.
