# Troubleshooting

- **Exit 1.** Review the case's observed status, assertion counts and reason in
  the JSON report. Check fixture ownership and resource policy in the application.
- **Exit 3.** Review missing observations or bodies, infrastructure statuses and
  the positive control. For an expected 404, verify that the control
  successfully accesses the same fixture through the same action.
- **HTTP 200 denial.** Add an exact assertion for a stable application-level
  denial marker and an absence assertion for any expected-to-be-hidden field.
- **Case binding error.** Align the suite revision and each observation's
  principal/resource/action binding to its declared case alias.
- **Parsing fails.** The capture inspector accepts one HTTP message with a
  textual start line. Provide UTF-8 text and retain credentials with the
  application harness only.
- **Output failure.** Create the destination directory and choose an output
  path distinct from all input files.
