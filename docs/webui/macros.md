# Macros

The Macros page lets you define, edit, execute, and manage multi-step request sequences. Macros are useful for automating workflows like authentication flows, multi-step API interactions, and session management.

![Macros](images/webui_macros.png)

## Macro list

The main page displays a table of all defined macros:

| Column | Description |
|--------|-------------|
| **Name** | Macro name (unique identifier) |
| **Description** | Optional description text |
| **Steps** | Number of steps in the macro (badge) |
| **Created** | Creation timestamp |
| **Updated** | Last modified timestamp |
| **Actions** | Run, Edit, Delete buttons |

Click any row to navigate to the macro detail/editor page.

### Actions

- **New Macro** -- Button in the header to create a new macro (navigates to `/macros/new`)
- **Run** -- Execute the macro immediately
- **Edit** -- Navigate to the macro editor
- **Delete** -- Delete the macro (with confirmation dialog)

The macro list polls for updates every 5 seconds. Polling pauses while the browser tab is hidden.

## Macro editor

The detail page (`/macros/{name}`, or `/macros/new` for a new macro) provides a full editor with two tabs:

- **Editor** -- Define and modify the macro
- **Run & Results** -- Execute the macro and view results

### Editor tab

The Editor tab has these sections:

- **Basic Information** -- **Name**, **Description** and **Timeout (ms)** of the whole macro
- **Initial Variables** -- Key-value pairs the macro starts with. **Add Variable** adds a row, **Remove** deletes one
- **Steps** -- The steps, in order. **Add Step** adds one

Click **Save Macro** to save, or **Cancel** to return to the macro list.

### Defining steps

Each step is a card titled "Step #N" with **Move up** / **Move down** buttons, **Collapse** / **Expand**, and **Remove** (shown when there is more than one step). Each step specifies:

- **Step ID** -- Unique identifier within the macro
- **Flow ID** -- The captured flow to use as the base request
- **Overrides**:
    - **Method** -- Optionally change the HTTP method (empty keeps the original)
    - **URL** -- Optionally change the request URL (empty keeps the original)
    - **Override Headers** -- Key-value editor for header overrides
    - **Override Body** -- Optionally replace the request body; supports `§variable§` templates
- **Error Handling**:
    - **On Error** -- **Abort** (stop the macro), **Skip** (skip the failed step and continue), or **Retry**
    - **Retry Count** and **Retry Delay (ms)** -- Shown only for **Retry**
    - **Step Timeout (ms)** -- Timeout of this step

### Template warnings

When you save a macro, any warnings from the server's define-time template checks (see [macro](../help/macro.md)) are shown as toasts (up to three, followed by an "...and N more template warning(s)" summary). The macro is still saved.

If a warning names an undefined `§var§` (often a typo such as `§sesion_cookie§`), ignore it when you plan to supply the value at run time, and otherwise fix the name: at run time an unresolved `§var§` is sent on the wire literally. See [macro](../help/macro.md) for how a run reports it.

### Extraction Rules

Each step can define extraction rules to capture values for use in subsequent steps. **Add Rule** adds one. Each rule specifies:

- **Variable Name** -- Name to store the extracted value (referenced as `§variable_name§` in later steps)
- **From** -- **Request** or **Response**
- **Source** -- Where to find the value:
    - **Header** -- Extract from the header given in **Header Name**, plus an optional **Regex** / **Group** applied to its value
    - **Body (regex)** -- Extract with the **Regex** and its capture **Group**
    - **Body (JSON Path)** -- Extract with the **JSON Path** expression
    - **Status Code** -- Capture the response status code
    - **URL** -- Capture the request URL, optionally narrowed with **Regex** / **Group**
- **Default** -- Fallback value if extraction fails
- **Required** -- Whether the macro should fail if extraction fails

### Guard Condition

A step can run conditionally. Tick **Enabled** in the Guard Condition section to show its fields. A guard evaluates the result of a previous step and decides whether the current step runs:

- **Reference Step** -- The step whose result to evaluate
- **Status Code** -- Match a specific status code
- **Status Range Min** / **Status Range Max** -- Match a range of status codes
- **Header Match** -- Header names with regex patterns to match
- **Body Match (regex)** -- Match body content
- **Extracted Var** -- Check an extracted variable's value
- **Negate** -- Invert the condition

### Run & Results tab

- **Runtime Variables** -- Override or add variables before running the macro (**Add Variable** / **Remove**)
- **Run Macro** -- Execute the saved macro. Disabled for a macro that has not been saved yet

After the run, the tab shows:

- **Execution Result** -- **Status**, **Macro**, **Steps Executed**, and **Error** if the run failed
- **Step Results** -- A table with **Step**, **Status**, **Status Code**, **Duration** and **Error** for each step
- **KV Store** -- The variables at the end of the run, as **Key** and **Value**

## Related pages

- [macro tool](../help/macro.md) -- macros and the MCP tool reference
