# Which apps belong together?

**Alpha layout · 20 December 2026** · Bureau Suite, Robofolio, MiPropti Suite and HRbock Suite offer group and individual installs. RoboVous remains a standalone booking calendar. The nine packages reviewed here retain their IDs and one creation action each. Version links point to the source revisions reviewed. The workflow examples and proposed permissions below guide app design. Installing a suite does not provision roles or connect Pearls.

| Family | What Bazaar offers | What a user creates |
| --- | --- | --- |
| **MiPropti** | One suite with three independently installable apps | A building, an operator desk or an owner mandate |
| **HRbock** | One suite with five independently installable apps | An employer’s register, deployment desk, payroll, safety file or academy |
| **RoboVous** | One standalone app | A booking calendar covering everyone who competes for the same time or resources |

## Five different decisions

- **Suite.** Group apps people often discover or install together. Keep each app available separately. In New Pearl, group the installed choices by suite and show each app’s icon and name.
- **App.** Keep a separate signed SPK when someone must be able to omit the executable, approve its release independently or run it without the other product. One app can offer several Pearl types.
- **Pearl type.** Offer a distinct creation action when the user is starting a different kind of durable workspace with the same code and release cycle. Its identity must survive reopen, copy and restore.
- **Pearl.** Create another instance when ownership, lifetime or sharing changes. A second association needs a second Building Pearl. It can reuse the same installed app.
- **Role, record or preset.** Keep one source of truth when people are looking at the same booking, lease or pay run. Enforce access on the server. A preset can choose defaults without granting access.

## What one click means

A signed-in user chooses **Install all** in [Alpha Bazaar](https://bazaar.alpha.pbay.lu/). The Shell checks the exact package list and handles each member separately. A failed member can be retried. Current and newer installs stay in place. No Pearl is created, connected or upgraded by the suite button.

Keep approval per SPK. A suite needs no parent executable or additional chain permission. If code must be absent, leave it out of the signed package. Hiding or encrypting a launch path still ships the code. Someone invited to an existing Pearl can follow the share without installing a suite.

[Shell installer](https://github.com/melusina-os/melusina-os-sandstorm/blob/b781028f78404185fa42a20a1bd4ced51a06dc3e/shell/imports/shared/suite-install.mjs) · [Bazaar installer](https://github.com/hrbrlife/melusina-static-store/blob/4d9dc369a29fe93d05548edab07cad803673382a/src/suite-install.mjs) · [Alpha catalog](https://store.alpha.pbay.lu/apps/index.json)

## MiPropti

**One suite · Three apps** · The old seven-part layout describes jobs people do. The three published packages reflect who controls the records. Keep all three and group them in Bazaar.

| App and Pearl type | Create one per | What belongs inside |
| --- | --- | --- |
| **Building** | Co-ownership or association with its own records | Lots, common assets, inspections, maintenance, cases, notices and shared obligations |
| **Operator Desk** | Management company or independently operated portfolio | Work across properties, queues, dispatch, disruptions and settlement handoffs |
| **Owner Mandate** | Independently revocable agreement with a principal, possibly covering several units | Authority by unit, lease, short stay, rent, approved costs and the owner’s payout share |

### Where the old seven go

- **Register, facilities and council.** Keep the property register and common facilities in Building. Council members get a limited review role there. Private equipment belongs with the owner’s mandate.
- **Finance.** Keep building obligations in Building and private rent in Owner Mandate. Operator Desk can send each mandate its own payout rows. Let Keesbuch Book handle accounting through an approved connection.
- **Residents.** Give the occupant access to the relevant lot, notice or tenancy. Add a scoped view where one is missing. A resident should never need the management suite to read a notice.
- **Field and contractors.** Issue a grant for the specific job and its evidence. Use HRbock Deploy if a contractor independently manages a workforce. Keep the employer’s records under its control.

### The managing agent changes

The association should keep its Building Pearl. Revoke the old desk’s grants and connect the successor. Each owner decides separately whether to renew a mandate. Neither desk needs a copy of every private rental file.

Offer **Property management**, **Rental management** and **Both** as setup choices in Owner Mandate. Scope the actual grants by activity, unit, dates and clause. Letting can expire while upkeep remains authorized. One firm serving 12 associations and 40 mandates needs three apps and 53 Pearls.

Consider a second mandate type only if it needs a distinct agreement workflow for the life of the Pearl and can share the same executable. A different fee or permission is too small a reason.

[Building 0.1.5](https://github.com/hrbrlife/miproptibuilding/blob/20ec82d7c7877c72575759a81ce2883b5eafd9b5/pearl.toml) · [Operator Desk 0.1.6](https://github.com/hrbrlife/operatordesk/blob/a6e29af95586550556a29ec9e613c765227385d7/pearl.toml) · [Owner Mandate 0.1.6](https://github.com/hrbrlife/ownermandate/blob/dfff123b2589ed6d6131d65313c46b3ec86381a8/pearl.toml)

[Payout handoff](https://github.com/hrbrlife/operatordesk/blob/a6e29af95586550556a29ec9e613c765227385d7/app/settlement.go) · [Mandate grants](https://github.com/hrbrlife/ownermandate/blob/dfff123b2589ed6d6131d65313c46b3ec86381a8/app/kinds.go)

## HRbock

**One suite · Five apps** · Use one Pearl of each needed type per employer. A small employer can start with Register. A dispatch provider can install Deploy alone. Keep the full set convenient for administrators who operate all five.

| App and Pearl type | What stays together | What another team may need |
| --- | --- | --- |
| **Register** | People, contracts, leave, qualifications and offboarding | A dated answer about employment or a required qualification |
| **Deploy** | Staffing, availability and reservations for a specific job revision | A confirmed assignment or refusal for that job |
| **Payroll** | Pay inputs, separate approval, frozen pay runs, payslips and accounting submissions | One person’s payslip or one approved posting to the employer’s book |
| **Safety** | Site and task risks, inspections, incident evidence and eligibility rules | Whether a person can do this task at this site, with an expiry |
| **Academy** | Courses, enrolments, funding, sessions and certification evidence | An issued qualification, its issuer and validity dates |

### Why keep Academy separate?

A training coordinator can organize courses without seeing employee files. A separate Academy is useful when a provider serves multiple employers or the employer needs course administration. If the requirement shrinks to recording completed certificates, keep those records in Register and omit Academy. A new “training” Pearl type would duplicate the employee record.

### Test the separation on one shift

A property manager requests a qualified worker. Deploy should check current employment, qualifications, site eligibility and the exact job revision, then reserve once. The manager gets an assignment. The manager has no reason to receive the worker’s pay, leave history or incident reports.

These limited responses are a design target. The reviewed Academy code keeps automatic transfer to Register disabled. Keep a reviewed evidence step until both ends prove the connection. When a worker leaves, verify each access removal independently.

Keep shifts, monthly runs, incidents and training sessions as records. Split a site into a new Safety Pearl only when it has separate control or retention. Use a scoped link for a payslip.

[Register 0.1.1](https://github.com/hrbrlife/hrbockregister/blob/89ec95bf901c63f2d5ff50f5df281566d36c9bef/pearl.toml) · [Deploy 0.1.2](https://github.com/hrbrlife/hrbockdeploy/blob/d9e5f900f1f01e373469981ebe23a77d375d7152/pearl.toml) · [Payroll 0.1.1](https://github.com/hrbrlife/hrbockpayroll/blob/41c1d589cc9d185d57e54a20480e34bd219efbd5/pearl.toml) · [Safety 0.1.1](https://github.com/hrbrlife/hrbocksafety/blob/7693e785a977b219d5ca64578bb5cc524cae26ba/pearl.toml) · [Academy 0.1.1](https://github.com/hrbrlife/hrbockacademy/blob/56b42d39357e58840f10c00ca46d89a5c68e9d4f/pearl.toml)

[Offboarding checks](https://github.com/hrbrlife/hrbockregister/blob/89ec95bf901c63f2d5ff50f5df281566d36c9bef/app/offboarding.go) · [Monthly run](https://github.com/hrbrlife/hrbockpayroll/blob/41c1d589cc9d185d57e54a20480e34bd219efbd5/app/payroll.go) · [Certificate handoff](https://github.com/hrbrlife/hrbockacademy/blob/56b42d39357e58840f10c00ca46d89a5c68e9d4f/app/academy.go)

## RoboVous

**One app · One booking calendar type** · Keep one authoritative schedule for the people, rooms and equipment that can block each other. Let a solo practice add a team or classes without moving its existing bookings.

| User’s choice | How to represent it | Why |
| --- | --- | --- |
| Solo, team, classes | Editable setup presets in one Pearl | A practitioner can take private appointments and run a group class in the same week. |
| Second location | A location in that Pearl when resources overlap | The same travelling host cannot accept both appointments. |
| Reception, host, client | Restricted roles or private links | Staff act on the same booking. Clients should only manage their own invitation or reservation. |
| Independent business | Another Pearl of the same type | Separate managers can control their own calendars when there is no shared capacity. |

### The second location test

A visit begins at **09:00**. Sixty minutes of service, 15 minutes of cleanup, 30 minutes of travel and 15 minutes of setup put the same host at the second site at **11:00** at the earliest. Splitting the sites into independent Pearls loses that guarantee unless a shared system reserves the host across both.

Keep capacity checks, waitlists, rescheduling and private links tied to the same booking. Consider a receptionist role and a host restricted to their own schedule if the existing Editor is too broad. These are proposed permission changes.

### Connections stay optional

- **Robofolio Cal and Contacts.** Request busy times or name lookup first. Ask separately for permission to write an event or save a contact.
- **MerMail, BotMother and Jinn.** Connect the chosen service for a draft, a booking link or read-only availability. Jinn can list services, find times and return the booking link. It cannot reserve a place through those operations.

A separate directory app would make sense if an independent operator manages listings for several businesses. Send customers to the authoritative calendar for booking and recheck availability there.

[RoboVous 0.39.0](https://github.com/hrbrlife/robovous/blob/2ab6f5c6f7a7ccbfdd2c955cc85729a17ddd233c/pearl.toml) · [Booking guide](https://github.com/hrbrlife/robovous/blob/2ab6f5c6f7a7ccbfdd2c955cc85729a17ddd233c/README.md) · [Public booking](https://github.com/hrbrlife/robovous/blob/2ab6f5c6f7a7ccbfdd2c955cc85729a17ddd233c/app/booking_public.go) · [Assistant tools](https://github.com/hrbrlife/robovous/blob/2ab6f5c6f7a7ccbfdd2c955cc85729a17ddd233c/app/live.go)
