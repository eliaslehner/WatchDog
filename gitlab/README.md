# GitLab Duo examples

These files come from the [GitLab AI Hackathon project](https://gitlab.com/gitlab-ai-hackathon/participants/35604497). They illustrate a second way to review changes. They run independently of the [Python CLI](../README.md) and its seven scanners.

| File | Role |
| --- | --- |
| [agents/agent.yml](agents/agent.yml) | Read-only Duo agent for an interactive project review |
| [flows/flow.yml](flows/flow.yml) | Duo flow that passes the scanner's answer to a reporter with permission to post a merge request note |
| [test-app/](test-app/) | Deliberately unsafe sample files, including a synthetic `.env`. Scan them locally. Never deploy them or add credentials. |
| [LICENSE](LICENSE) | GitLab's original MIT notice for the hackathon material |

## Choose a workflow

For reproducible checks, use [GitLab CI](../.gitlab-ci.yml). It runs the Python package offline and uploads a Code Quality report. The CLI's `--output gitlab` option prints Markdown. It never writes to GitLab.

To try the separate Duo example, use a test project with GitLab Duo enabled. Review the [custom flow schema](https://docs.gitlab.com/user/duo_agent_platform/flows/custom_flows_schema/) for your GitLab version. The YAML includes catalog metadata. Use the contents of `definition` when the editor expects the flow definition alone. Confirm that your instance supports the listed tools and that the flow identity may read the project and create merge request notes. Test it on a synthetic merge request first.

Duo can read raw diffs and source files. Its prompts request redaction, but the Python CLI's filtering and severity rules do not apply. Review the data policy and permissions before enabling it. This repository does not install a Duo agent, register a trigger or grant write access.
