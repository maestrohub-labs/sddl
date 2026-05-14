package sddl

// Well-known SDDL SID aliases from [MS-DTYP] §2.4.2.4 — only the entries that
// resolve to an absolute SID (no domain context required). Domain-relative
// aliases such as DA (Domain Admins) / DU (Domain Users) / EA (Enterprise
// Admins) / LA (Local Administrator) etc. require the local or root domain
// SID to expand and are intentionally omitted here; they fall through to
// numeric form. They can be added with a domain-resolver hook if a callsite
// ever needs them.
var codeToSID = map[string]string{
	"AN": "S-1-5-7",         // Anonymous Logon
	"AO": "S-1-5-32-548",    // Account Operators
	"AU": "S-1-5-11",        // Authenticated Users
	"BA": "S-1-5-32-544",    // Built-in Administrators
	"BG": "S-1-5-32-546",    // Built-in Guests
	"BO": "S-1-5-32-551",    // Backup Operators
	"BU": "S-1-5-32-545",    // Built-in Users
	"CD": "S-1-5-32-574",    // Certificate Service DCOM Access
	"CG": "S-1-3-1",         // Creator Group
	"CO": "S-1-3-0",         // Creator Owner
	"CY": "S-1-5-32-569",    // Cryptographic Operators
	"ED": "S-1-5-9",         // Enterprise Domain Controllers
	"ER": "S-1-5-32-573",    // Event Log Readers
	"ES": "S-1-5-32-576",    // RDS Endpoint Servers
	"HA": "S-1-5-32-578",    // Hyper-V Administrators
	"HI": "S-1-16-12288",    // High Mandatory Level
	"IS": "S-1-5-32-568",    // IIS_IUSRS
	"IU": "S-1-5-4",         // Interactive Users
	"LS": "S-1-5-19",        // Local Service
	"LU": "S-1-5-32-559",    // Performance Log Users
	"LW": "S-1-16-4096",     // Low Mandatory Level
	"ME": "S-1-16-8192",     // Medium Mandatory Level
	"MP": "S-1-16-8448",     // Medium Plus Mandatory Level
	"MS": "S-1-5-32-577",    // RDS Management Servers
	"MU": "S-1-5-32-558",    // Performance Monitor Users
	"NO": "S-1-5-32-556",    // Network Configuration Operators
	"NS": "S-1-5-20",        // Network Service
	"NU": "S-1-5-2",         // Network Users
	"OW": "S-1-3-4",         // Owner Rights
	"PO": "S-1-5-32-550",    // Printer Operators
	"PS": "S-1-5-10",        // Principal Self / Self
	"PU": "S-1-5-32-547",    // Power Users
	"RA": "S-1-5-32-575",    // RDS Remote Application Servers
	"RC": "S-1-5-12",        // Restricted Code
	"RD": "S-1-5-32-555",    // Remote Desktop Users
	"RE": "S-1-5-32-552",    // Replicator
	"RM": "S-1-5-32-580",    // Remote Management Users
	"RU": "S-1-5-32-554",    // Pre-Windows 2000 Compatible Access
	"SI": "S-1-16-16384",    // System Mandatory Level
	"SO": "S-1-5-32-549",    // Server Operators
	"SS": "S-1-18-1",        // Service Asserted Identity
	"SU": "S-1-5-6",         // Service
	"SY": "S-1-5-18",        // Local System
	"UD": "S-1-5-84-0-0-0-0-0", // User Mode Drivers
	"WD": "S-1-1-0",         // World / Everyone
	"WR": "S-1-5-33",        // Write Restricted Code
}

// Reverse lookup, built once at package init. Note this only ever maps
// canonical (decimal-authority) numeric strings back to their alias.
var sidToCode map[string]string

func init() {
	sidToCode = make(map[string]string, len(codeToSID))
	for code, numeric := range codeToSID {
		sidToCode[numeric] = code
	}
}
