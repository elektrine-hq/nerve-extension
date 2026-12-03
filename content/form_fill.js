globalThis.nerveContent = globalThis.nerveContent || {}

// What a form field asks for (card, address, new password) and how a stored
// value is written into it. No DOM access: content/form_fields.js reads the
// page, and the tests import this file directly.
globalThis.nerveContent.formFill = (function formFill() {
  const CARD_TOKENS = [
    "cc-name",
    "cc-given-name",
    "cc-family-name",
    "cc-number",
    "cc-exp",
    "cc-exp-month",
    "cc-exp-year",
    "cc-csc",
    "cc-type"
  ]
  const IDENTITY_TOKENS = [
    "name",
    "given-name",
    "additional-name",
    "family-name",
    "honorific-prefix",
    "organization",
    "email",
    "tel",
    "tel-national",
    "street-address",
    "address-line1",
    "address-line2",
    "address-level2",
    "address-level1",
    "postal-code",
    "country",
    "country-name",
    "username"
  ]
  const TEXT_TYPES = ["", "text", "email", "tel", "number", "search"]

  const CARD_RULES = [
    ["cc-exp", /\b(mm|mo) ?\/ ?(yy|yyyy|jj|jjjj|aa|aaaa)\b/],
    ["cc-csc", /\b(cvc|cvv|cvv2|cvc2|csc|cvn|cid)\b|security ?code|card ?code|verification ?(code|number|value)|sicherheitscode|prufnummer|codigo de seguridad|cryptogramme|codice di sicurezza/],
    ["cc-exp-month", /(exp|expiry|expiration|expires|card|cc|ablauf|venc|caduc|valid)\w* ?(month|mon|mm|monat|mes|mois)\b|\bexp ?m\b/],
    ["cc-exp-year", /(exp|expiry|expiration|expires|card|cc|ablauf|venc|caduc|valid)\w* ?(year|yr|yy|yyyy|jahr|ano|annee|anno)\b|\bexp ?y\b/],
    ["cc-exp", /\bexp(iry|iration|ires)?\b|valid ?(thru|through|until)|gultig bis|ablaufdatum|vencimiento|caducidad|date d ?expiration|scadenza/],
    ["cc-number", /card ?(number|num|no|nr)\b|\bcc ?(number|num|no)\b|\bccnum|credit ?card(?! ?(name|holder|type))|kartennummer|numero de (la )?(tarjeta|carte)|numero (della )?carta/],
    ["cc-name", /card ?holder|name on (the )?card|\b(card|cc) ?name|holder ?name|karteninhaber|titular|nom du titulaire|intestatario|nome sulla carta/],
    ["cc-type", /card ?(type|brand)|\bcc ?type|kartentyp|tipo de tarjeta/]
  ]
  // Month and year boxes often say only "MM" and "YY"; trust that next to a card number.
  const CARD_SECTION_RULES = [
    ["cc-exp-month", /\b(month|mm|monat|mes|mois)\b/],
    ["cc-exp-year", /\b(year|yy|yyyy|jahr|ano|annee)\b/]
  ]
  const IDENTITY_RULES = [
    ["email", /e ?mail|correo|courriel/],
    ["tel", /phone|\btel\b|telephone|mobile|\bcell\b|\bhandy\b|telefon|telefono/],
    ["postal-code", /\bzip|postal|post ?code|\bplz\b|postleitzahl|codigo postal|code postal|\bcap\b/],
    ["address-line2", /address ?(line)? ?2\b|\baddr ?2\b|\bline ?2\b|apartment|\bapt\b|\bsuite\b|adresszusatz|complemento/],
    ["country", /country|\bland\b|\bpais\b|\bpays\b|paese|\bnation\b/],
    ["address-level1", /\bstate\b|province|\bregion\b|\bcounty\b|bundesland|provincia|\bestado\b|departement/],
    ["address-level2", /\bcity\b|\btown\b|locality|\bstadt\b|\bort\b|ciudad|\bville\b|citta|suburb|municipio/],
    ["organization", /company|organi[sz]ation|\bfirma\b|empresa|societe|azienda|business name/],
    ["honorific-prefix", /salutation|honorific|anrede|tratamiento|civilite|\bname ?prefix\b/],
    ["additional-name", /middle ?(name|initial)|\bmname\b/],
    ["given-name", /first ?name|given ?name|\bfname\b|forename|vorname|prenom|\bnombre\b(?!.*apellido)|\bnome\b/],
    ["family-name", /last ?name|family ?name|surname|\blname\b|nachname|apellido|nom de famille|cognome/],
    ["address-line1", /address ?(line)? ?1\b|\baddr ?1\b|\bline ?1\b|street|address|\baddr\b|strasse|direccion|adresse|\bcalle\b|indirizzo/],
    ["name", /full ?name|\bname\b|vollstandiger name|nombre completo|nom complet|\bnom\b/]
  ]
  const NOT_A_PERSON_NAME = /user ?name|login|company|card|account|nick|display|file|screen|domain|host|search|coupon|promo|gift/

  const MONTH_NAMES = [
    ["jan", "janv", "ene", "gen"],
    ["feb", "fev", "febr"],
    ["mar", "mrz", "maer", "mae"],
    ["apr", "avr", "abr"],
    ["may", "mai", "mayo", "mag"],
    ["jun", "juin", "giu"],
    ["jul", "juil", "lug"],
    ["aug", "ago", "aou"],
    ["sep", "set"],
    ["oct", "okt", "ott"],
    ["nov"],
    ["dec", "dez", "dic"]
  ]

  const US_STATES = {
    AL: "Alabama", AK: "Alaska", AZ: "Arizona", AR: "Arkansas", CA: "California", CO: "Colorado",
    CT: "Connecticut", DE: "Delaware", DC: "District of Columbia", FL: "Florida", GA: "Georgia",
    HI: "Hawaii", ID: "Idaho", IL: "Illinois", IN: "Indiana", IA: "Iowa", KS: "Kansas",
    KY: "Kentucky", LA: "Louisiana", ME: "Maine", MD: "Maryland", MA: "Massachusetts",
    MI: "Michigan", MN: "Minnesota", MS: "Mississippi", MO: "Missouri", MT: "Montana",
    NE: "Nebraska", NV: "Nevada", NH: "New Hampshire", NJ: "New Jersey", NM: "New Mexico",
    NY: "New York", NC: "North Carolina", ND: "North Dakota", OH: "Ohio", OK: "Oklahoma",
    OR: "Oregon", PA: "Pennsylvania", RI: "Rhode Island", SC: "South Carolina", SD: "South Dakota",
    TN: "Tennessee", TX: "Texas", UT: "Utah", VT: "Vermont", VA: "Virginia", WA: "Washington",
    WV: "West Virginia", WI: "Wisconsin", WY: "Wyoming", PR: "Puerto Rico",
    AB: "Alberta", BC: "British Columbia", MB: "Manitoba", NB: "New Brunswick",
    NL: "Newfoundland and Labrador", NS: "Nova Scotia", ON: "Ontario", PE: "Prince Edward Island",
    QC: "Quebec", SK: "Saskatchewan"
  }

  const COUNTRY_ALIASES = {
    US: ["usa", "united states of america", "america", "u s a", "u s"],
    GB: ["uk", "great britain", "england", "united kingdom of great britain and northern ireland"],
    DE: ["deutschland"],
    NL: ["holland", "the netherlands"],
    KR: ["korea", "republic of korea"],
    RU: ["russian federation"],
    CZ: ["czech republic"]
  }

  const BRAND_ALIASES = {
    visa: ["visa"],
    mastercard: ["mastercard", "master card", "mc"],
    amex: ["amex", "american express", "americanexpress"],
    discover: ["discover"],
    dinersclub: ["diners", "diners club", "dinersclub"],
    jcb: ["jcb"],
    unionpay: ["unionpay", "union pay", "cup"],
    maestro: ["maestro"]
  }

  // Lowercase words, no accents, camelCase and _-.[] split, for the regexes above.
  function fieldKey(parts) {
    return parts
      .filter(Boolean)
      .map((part) => String(part).replace(/([a-z])([A-Z])/g, "$1 $2"))
      .join(" ")
      .normalize("NFD")
      .replace(/[̀-ͯ]/g, "")
      .toLowerCase()
      .replace(/[_\-.[\]:*()]+/g, " ")
      .replace(/ß/g, "ss")
      .replace(/\s+/g, " ")
      .trim()
  }

  function autocompleteToken(value) {
    const tokens = String(value || "").toLowerCase().trim().split(/\s+/).reverse()
    return tokens.find((token) => CARD_TOKENS.includes(token) || IDENTITY_TOKENS.includes(token)) || ""
  }

  // field: { tag, type, autocomplete, name, id, placeholder, ariaLabel, label }.
  // Returns { kind: "card" | "identity", token, explicit } or null.
  function classifyField(field, { cardSection = false } = {}) {
    const tag = String(field.tag || "input").toLowerCase()
    const type = String(field.type || "").toLowerCase()

    if (tag === "input" && !TEXT_TYPES.includes(type)) return null
    if (!["input", "select", "textarea"].includes(tag)) return null

    const token = autocompleteToken(field.autocomplete)

    if (token) {
      return { kind: CARD_TOKENS.includes(token) ? "card" : "identity", token, explicit: true }
    }

    const key = fieldKey([field.name, field.id, field.placeholder, field.ariaLabel, field.label])
    if (!key) return null

    for (const [rule, pattern] of CARD_RULES) {
      if (pattern.test(key)) return { kind: "card", token: rule, explicit: false }
    }

    if (cardSection) {
      for (const [rule, pattern] of CARD_SECTION_RULES) {
        if (pattern.test(key)) return { kind: "card", token: rule, explicit: false }
      }
    }

    if (type === "email") return { kind: "identity", token: "email", explicit: false }
    if (type === "tel") return { kind: "identity", token: "tel", explicit: false }

    for (const [rule, pattern] of IDENTITY_RULES) {
      if (!pattern.test(key)) continue
      if (rule === "name" && NOT_A_PERSON_NAME.test(key)) return null
      return { kind: "identity", token: rule, explicit: false }
    }

    if (/^title$/.test(fieldKey([field.name])) || /^title$/.test(fieldKey([field.id]))) {
      return { kind: "identity", token: "honorific-prefix", explicit: false }
    }

    return null
  }

  // Which dropdown a focused field gets. Cards always; an address field only
  // in a form of address fields with no password, so sign-in emails stay logins.
  function fieldMode({ classification, hasPassword = false, cardCount = 0, identityCount = 0 }) {
    if (!classification) return null

    if (classification.kind === "card") {
      return classification.explicit || cardCount >= 2 ? "card" : null
    }

    if (hasPassword) return null
    return identityCount >= 3 ? "identity" : null
  }

  function cardParts(card = {}) {
    const month = Number.parseInt(String(card.exp_month || "").replace(/\D/g, ""), 10)
    let year = Number.parseInt(String(card.exp_year || "").replace(/\D/g, ""), 10)

    if (year >= 0 && year < 100) year += 2000

    return {
      month: month >= 1 && month <= 12 ? month : null,
      year: Number.isFinite(year) ? year : null
    }
  }

  // "MM/YY" unless the field asks for a four-digit year by its placeholder or length.
  function formatExpiry(month, year, { maxLength = -1, placeholder = "" } = {}) {
    if (!month || !year) return ""

    const hint = String(placeholder || "").toLowerCase()
    let longYear

    if (/yyyy|jjjj|aaaa/.test(hint)) longYear = true
    else if (/yy|jj|aa/.test(hint)) longYear = false
    else longYear = maxLength === 6 || maxLength === 7

    let separator = "/"

    if (/\s\/\s/.test(hint)) separator = " / "
    else if (/-/.test(hint)) separator = "-"
    else if (/\//.test(hint)) separator = "/"
    else if (/^(mm|mo)(yy|jj|aa)/.test(hint) || maxLength === 4 || maxLength === 6) separator = ""

    const yearText = longYear ? String(year) : String(year % 100).padStart(2, "0")
    const value = `${String(month).padStart(2, "0")}${separator}${yearText}`

    return maxLength > 0 && value.length > maxLength ? value.replace(/\s/g, "") : value
  }

  function formatMonth(month, { placeholder = "", maxLength = -1 } = {}) {
    if (!month) return ""
    return /^m$/i.test(String(placeholder).trim()) || maxLength === 1 ? String(month) : String(month).padStart(2, "0")
  }

  function formatYear(year, { placeholder = "", maxLength = -1 } = {}) {
    if (!year) return ""
    const shortHint = /^(yy|jj|aa)$/i.test(String(placeholder).trim())
    return maxLength === 2 || shortHint ? String(year % 100).padStart(2, "0") : String(year)
  }

  function joinWords(...parts) {
    return parts.map((part) => String(part || "").trim()).filter(Boolean).join(" ")
  }

  function splitName(fullName) {
    const words = String(fullName || "").trim().split(/\s+/).filter(Boolean)
    if (words.length < 2) return { given: words[0] || "", family: "" }
    return { given: words.slice(0, -1).join(" "), family: words[words.length - 1] }
  }

  // The value a text field gets. `field` has { tag, maxLength, placeholder };
  // `section` says which other fields share the form ({ hasLine2 }).
  function valueForField(kind, token, data = {}, field = {}, section = {}) {
    return kind === "card" ? cardValue(token, data, field) : identityValue(token, data, field, section)
  }

  function cardValue(token, card, field) {
    const { month, year } = cardParts(card)

    switch (token) {
      case "cc-name":
        return String(card.cardholder || "").trim()
      case "cc-given-name":
        return splitName(card.cardholder).given
      case "cc-family-name":
        return splitName(card.cardholder).family
      case "cc-number":
        return String(card.number || "").replace(/[\s-]/g, "")
      case "cc-exp":
        return formatExpiry(month, year, field)
      case "cc-exp-month":
        return formatMonth(month, field)
      case "cc-exp-year":
        return formatYear(year, field)
      case "cc-csc":
        return String(card.code || "").trim()
      case "cc-type":
        return String(card.brand || "").trim()
      default:
        return ""
    }
  }

  function identityValue(token, identity, field, section) {
    const value = (name) => String(identity[name] || "").trim()

    switch (token) {
      case "name":
        return joinWords(identity.first_name, identity.middle_name, identity.last_name)
      case "given-name":
        return value("first_name")
      case "additional-name":
        return value("middle_name")
      case "family-name":
        return value("last_name")
      case "honorific-prefix":
        return value("title")
      case "organization":
        return value("company")
      case "email":
        return value("email")
      case "tel":
      case "tel-national":
        return value("phone")
      case "username":
        return value("username")
      case "street-address":
        if (section.hasLine2) return value("address1")
        return [value("address1"), value("address2")].filter(Boolean).join(field.tag === "textarea" ? "\n" : ", ")
      case "address-line1":
        return value("address1")
      case "address-line2":
        return value("address2")
      case "address-level2":
        return value("city")
      case "address-level1":
        return value("state")
      case "postal-code":
        return value("postal_code")
      case "country":
        return countryCode(value("country")) || value("country")
      case "country-name":
        return countryName(value("country")) || value("country")
      default:
        return ""
    }
  }

  function plain(value) {
    return fieldKey([value]).replace(/[^a-z0-9 ]/g, "").replace(/\s+/g, " ").trim()
  }

  let regionNames = null
  let countryByName = null

  function regionNameList() {
    if (regionNames) return regionNames
    regionNames = []

    try {
      const display = new Intl.DisplayNames(["en"], { type: "region", fallback: "none" })

      for (let first = 65; first <= 90; first += 1) {
        for (let second = 65; second <= 90; second += 1) {
          const code = String.fromCharCode(first, second)
          const name = display.of(code)
          if (name && name !== code) regionNames.push([code, name])
        }
      }
    } catch (_error) {
      regionNames = []
    }

    return regionNames
  }

  function countryCode(stored) {
    const text = String(stored || "").trim()
    if (!text) return ""
    if (/^[a-z]{2}$/i.test(text)) return text.toUpperCase()

    if (!countryByName) {
      countryByName = new Map(regionNameList().map(([code, name]) => [plain(name), code]))

      for (const [code, aliases] of Object.entries(COUNTRY_ALIASES)) {
        for (const alias of aliases) countryByName.set(plain(alias), code)
      }
    }

    return countryByName.get(plain(text)) || ""
  }

  function countryName(stored) {
    const code = countryCode(stored)
    const found = code && regionNameList().find(([candidate]) => candidate === code)
    return found ? found[1] : String(stored || "").trim()
  }

  function localCountryName(code, locale) {
    try {
      return new Intl.DisplayNames([locale], { type: "region", fallback: "none" }).of(code) || ""
    } catch (_error) {
      return ""
    }
  }

  function monthFromText(text) {
    const value = plain(text)
    if (!value) return null

    const digits = value.match(/^0?(\d{1,2})\b/)
    if (digits) {
      const month = Number.parseInt(digits[1], 10)
      return month >= 1 && month <= 12 ? month : null
    }

    const word = value.match(/[a-z]+/)?.[0] || ""
    if (word.length < 3) return null

    const index = MONTH_NAMES.findIndex((names) => names.some((name) => word.startsWith(name)))
    return index >= 0 ? index + 1 : null
  }

  function brandKey(value) {
    const text = plain(value)
    if (!text) return ""

    for (const [key, aliases] of Object.entries(BRAND_ALIASES)) {
      if (aliases.some((alias) => text === alias || text.replace(/ /g, "") === alias.replace(/ /g, ""))) return key
    }

    return text.replace(/ /g, "")
  }

  // Index of the <select> option for a value, or -1. `options` are
  // [{ value, text }]; `locale` is the page language, for country names.
  function optionIndex(kind, token, data = {}, options = [], { locale = "" } = {}) {
    const usable = (option) => String(option.value ?? "").trim() !== "" || String(option.text ?? "").trim() !== ""
    const find = (test) => options.findIndex((option) => usable(option) && test(option))

    if (kind === "card") {
      const { month, year } = cardParts(data)

      if (token === "cc-exp-month") {
        if (!month) return -1
        const byValue = find((option) => /^\d{1,2}$/.test(String(option.value).trim()) && Number(option.value) === month)
        return byValue >= 0 ? byValue : find((option) => monthFromText(option.text) === month || monthFromText(option.value) === month)
      }

      if (token === "cc-exp-year") {
        if (!year) return -1
        const wanted = [String(year), String(year % 100).padStart(2, "0")]
        return find((option) => wanted.includes(String(option.value).trim()) || wanted.includes(String(option.text).trim()))
      }

      if (token === "cc-type") {
        const wanted = brandKey(data.brand)
        return wanted ? find((option) => brandKey(option.value) === wanted || brandKey(option.text) === wanted) : -1
      }
    }

    const wanted = String(valueForField(kind, token, data, { tag: "select" }) || "")
    if (!wanted) return -1

    if (kind === "identity" && (token === "country" || token === "country-name")) {
      const code = countryCode(data.country)
      const names = new Set(
        [data.country, code && countryName(code), code && locale && localCountryName(code, locale), ...(COUNTRY_ALIASES[code] || [])]
          .filter(Boolean)
          .map(plain)
      )
      const byCode = code ? find((option) => String(option.value).trim().toUpperCase() === code) : -1
      if (byCode >= 0) return byCode
      return find((option) => names.has(plain(option.text)) || names.has(plain(option.value)) || (code && countryCode(option.text) === code))
    }

    if (kind === "identity" && token === "address-level1") {
      const upper = wanted.toUpperCase()
      const names = new Set([plain(wanted)])

      if (US_STATES[upper]) names.add(plain(US_STATES[upper]))
      for (const [abbr, name] of Object.entries(US_STATES)) {
        if (plain(name) === plain(wanted)) names.add(plain(abbr))
      }

      return find((option) => names.has(plain(option.value)) || names.has(plain(option.text)))
    }

    const target = plain(wanted)
    const exact = find((option) => plain(option.value) === target || plain(option.text) === target)
    return exact >= 0 ? exact : find((option) => target.length >= 3 && plain(option.text).startsWith(target))
  }

  const CURRENT_PASSWORD = /current|\bold\b|existing|aktuell|bisherig|actual|ancien/
  const CONFIRM_PASSWORD = /confirm|repeat|again|retype|re ?type|re ?enter|verify|verification|wiederhol|bestatig|confirmar|repetir|confirmer|password ?2\b|\bpass ?2\b|pwd ?2\b/
  const NEW_PASSWORD = /\bnew\b|\bneu|nouveau|nuevo|create|choose|\bset\b/
  const SIGN_UP = /sign ?up|register|registr|create ?(an |your )?account|new ?account|join|get started|enroll|konto erstellen|crear cuenta|inscri|creer un compte|change ?password|reset ?password|new ?password|update ?password|set ?password/
  const SIGN_IN = /sign ?in|log ?in|logon|anmelden|einloggen|iniciar sesion|connexion|se connecter|accedi/

  // Roles for a form's password fields, in DOM order. `passwords` are
  // [{ autocomplete, key }] and `form` is { attributes, buttons } text.
  // Returns { roles: ("current" | "new" | "confirm" | null)[], newPassword }.
  function passwordRoles(passwords = [], form = {}) {
    const roles = passwords.map(({ autocomplete = "", key = "" }) => {
      const tokens = String(autocomplete).toLowerCase().split(/\s+/)
      const text = fieldKey([key])

      if (tokens.includes("current-password")) return "current"
      if (CONFIRM_PASSWORD.test(text)) return "confirm"
      if (tokens.includes("new-password")) return "new"
      if (CURRENT_PASSWORD.test(text)) return "current"
      if (NEW_PASSWORD.test(text)) return "new"
      return null
    })

    const signUp = signUpForm(form)

    if (passwords.length === 1) {
      if (roles[0] === "new" || (roles[0] === null && signUp)) return { roles: ["new"], newPassword: true }
      return { roles: [roles[0] === "confirm" ? null : roles[0]], newPassword: false }
    }

    if (passwords.length === 2) {
      if (roles.every((role) => role === "current")) return { roles, newPassword: false }
      if (roles[0] === "current" && roles[1] !== "current") return { roles: ["current", "new"], newPassword: true }
      if (roles[1] === "current") return { roles: ["new", "current"], newPassword: true }
      return { roles: ["new", "confirm"], newPassword: true }
    }

    if (passwords.length >= 3) {
      let current = roles.indexOf("current")
      if (current < 0) current = Math.max(roles.indexOf(null), 0)
      let seenNew = false

      const filled = roles.map((role, index) => {
        if (index === current) return "current"
        if (!seenNew && role !== "confirm") {
          seenNew = true
          return "new"
        }
        return "confirm"
      })

      return { roles: filled, newPassword: true }
    }

    return { roles, newPassword: false }
  }

  function signUpForm({ attributes = "", buttons = "" } = {}) {
    const buttonText = fieldKey([buttons])
    const attributeText = fieldKey([attributes])

    if (SIGN_UP.test(buttonText)) return true
    if (SIGN_IN.test(buttonText)) return false
    return SIGN_UP.test(attributeText) && !SIGN_IN.test(attributeText)
  }

  return {
    CARD_TOKENS,
    IDENTITY_TOKENS,
    fieldKey,
    classifyField,
    fieldMode,
    formatExpiry,
    formatMonth,
    formatYear,
    valueForField,
    optionIndex,
    countryCode,
    countryName,
    passwordRoles
  }
})()
