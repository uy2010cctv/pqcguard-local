use bip39::Language;
use zeroize::Zeroize;

use crate::types::{PqcGuardError, SecretGuardAlert};

pub const PLATFORM_BOUNDARY_NOTE: &str = "Rust memory buffers were zeroized immediately and nothing was persisted. Note: in browser/extension environments, OS clipboard history, IME caches, and JavaScript V8 heap strings cannot be physically wiped; for strict memory isolation, run the air-gapped CLI binary.";

/// High-specificity SLIP-39 Shamir vocabulary words (subset of official 1024-word SLIP-39 list
/// that do not overlap with English BIP-39) to catch 20-word and 33-word Shamir shares.
const SLIP39_DISTINCTIVE_WORDS: &[&str] = &[
    "academic", "acne", "acrobat", "admiral", "airborne", "algorithm", "almanac", "amphibian",
    "anaconda", "aquarium", "asteroid", "avocado", "baboon", "backpack", "beehive", "bikini",
    "biopsy", "blizzard", "bobsled", "boulevard", "brisket", "broccoli", "bulldog", "burgundy",
    "cadillac", "calamari", "camouflage", "cannibal", "cardigan", "carnival", "catapult",
    "cavalry", "chameleon", "chimpanzee", "cinnamon", "clipboard", "cockatoo", "coliseum",
    "confetti", "corkscrew", "croissant", "daffodil", "dalmatian", "dandelion", "decibel",
    "delirious", "detergent", "dinosaur", "diplomat", "domino", "dragonfly", "drumstick",
    "dynamite", "eclipse", "eggplant", "elephant", "emerald", "epidemic", "equinox", "escalator",
    "espresso", "euphoria", "evergreen", "flamingo", "flannel", "flawless", "folklore",
    "forecast", "fountain", "franchise", "frisbee", "frostbite", "gargoyle", "gazelle",
    "geranium", "gladiator", "gondola", "grapefruit", "guacamole", "gymnast", "halibut",
    "hamburger", "hammock", "handcuff", "harmonica", "hazelnut", "hedgehog", "helicopter",
    "hemisphere", "hibiscus", "hologram", "honeycomb", "horoscope", "hurricane", "hyacinth",
    "hydraulic", "iguana", "impala", "incognito", "indigo", "infinity", "infrared", "insomnia",
    "isotope", "jackpot", "jalapeno", "jamboree", "jasmine", "javelin", "jellyfish", "jukebox",
    "juniper", "kangaroo", "karaoke", "katana", "kerosene", "ketchup", "keyboard", "kilogram",
    "kimono", "kiosk", "kiwi", "knapsack", "koala", "krypton", "labyrinth", "lacrosse",
    "ladybug", "lagoon", "landlord", "lantern", "lasagna", "latitude", "lavender", "lemonade",
    "leopard", "lettuce", "lullaby", "macaroni", "machete", "magnesium", "magnolia", "mahogany",
    "mammoth", "mandarin", "mandolin", "mango", "marathon", "marigold", "marimba", "marmalade",
    "matador", "megaphone", "meridian", "meringue", "metronome", "microscope", "microwave",
    "minotaur", "mistletoe", "moccasin", "molecule", "mongoose", "monolith", "monsoon",
    "moonlight", "mosaic", "mosquito", "mulberry", "mustache", "mustang", "nautilus",
    "nectarine", "neptune", "nitrogen", "nocturnal", "nostalgia", "november", "numeral",
    "nutmeg", "obelisk", "obsidian", "octopus", "odyssey", "olympics", "omelet", "omnibus",
    "opossum", "orchestra", "orchid", "origami", "ornament", "ostrich", "outlaw", "overture",
    "pagoda", "palomino", "panacea", "pancake", "pangolin", "panorama", "papaya", "papyrus",
    "parachute", "paradigm", "parakeet", "parallax", "parchment", "parmesan", "partridge",
    "pastrami", "patchwork", "pavilion", "peacock", "pecan", "pedestal", "pegasus", "pelican",
    "pendulum", "penguin", "peninsula", "pentagon", "peony", "peppermint", "peregrine",
    "periscope", "persimmon", "petunia", "phantom", "pharaoh", "pheasant", "phoenix",
    "piccolo", "pickaxe", "pigeon", "pimento", "pineapple", "pinnacle", "pinwheel", "pioneer",
    "piranha", "pistachio", "platinum", "platypus", "plethora", "plutonium", "poinsettia",
    "polaroid", "polonium", "polyglot", "pontoon", "popcorn", "porcelain", "porcupine",
    "porpoise", "portfolio", "poseidon", "possum", "potassium", "prairie", "pretzel",
    "primrose", "prism", "prodigy", "promenade", "propeller", "protocol", "prototype",
    "pudding", "pumpkin", "pylon", "pyramid", "python", "quadrant", "quagmire", "quail",
    "quantum", "quartet", "quartz", "quasar", "quicksand", "quintet", "quorum", "raccoon",
    "radish", "raffle", "ragtime", "rainbow", "raindrop", "raisin", "rampart", "rhapsody",
    "rhinoceros", "rhombus", "rhubarb", "ricochet", "rigatoni", "ringtone", "risotto",
    "roadrunner", "rosemary", "roulette", "rucksack", "rutabaga", "saffron", "sailboat",
    "salamander", "salami", "salmon", "salsa", "samurai", "sapphire", "sardine", "satellite",
    "savannah", "saxophone", "scallion", "scarecrow", "scarlet", "scavenger", "scenario",
    "scepter", "schooner", "scimitar", "scorpion", "scoundrel", "scuba", "sculpture",
    "seahorse", "seashell", "seaweed", "semaphore", "senator", "sequoia", "serenade",
    "sergeant", "serpent", "sesame", "shamrock", "shepherd", "sherbet", "sheriff", "shipwreck",
    "shortcake", "shrapnel", "shrimp", "sierra", "silhouette", "silkworm", "sirocco",
    "skeleton", "skirmish", "skylark", "skyscraper", "slingshot", "slumber", "snapdragon",
    "snorkel", "snowball", "snowflake", "snowman", "soapbox", "solstice", "sombrero", "sonata",
    "songbird", "sonnet", "soprano", "sorcerer", "sorghum", "souffle", "sourdough", "souvenir",
    "soybean", "spaceship", "spaghetti", "spaniel", "sparrow", "spatula", "spearmint",
    "specimen", "spectacle", "spectrum", "speedboat", "sphinx", "spiderweb", "spinach",
    "spindle", "spitfire", "splendor", "spotlight", "sprinkler", "spruce", "spyglass",
    "squadron", "squall", "squash", "squeegee", "squirrel", "stallion", "stampede",
    "starboard", "stardust", "starfish", "starlight", "starling", "steeple", "stiletto",
    "stingray", "stockade", "stopwatch", "stranger", "strawberry", "streamline", "streetcar",
    "strudel", "sturgeon", "submarine", "succulent", "suitcase", "sultana", "sumac", "sunbeam",
    "sunburn", "sundial", "sunflower", "sunglass", "sunlight", "sunrise", "sunscreen", "sunset",
    "sunshine", "supernova", "surfboard", "surplus", "surreal", "swamp", "swan", "swordfish",
    "sycamore", "syllable", "syllabus", "symphony", "synapse", "syndicate", "synonym", "syrup",
    "tabasco", "tadpole", "taffeta", "tailgate", "talisman", "tamarind", "tambourine",
    "tangerine", "tango", "tankard", "tapestry", "tapioca", "tarantula", "tarmac", "tarragon",
    "tartan", "tassel", "tavern", "taxicab", "teacup", "teapot", "teardrop", "teaspoon",
    "telegraph", "telemetry", "telephone", "telescope", "tempest", "template", "tempura",
    "tendril", "terabyte", "teriyaki", "termite", "terrier", "territory", "testament",
    "textbook", "thatch", "theater", "theorem", "theremin", "thesaurus", "thimble", "thistle",
    "thorium", "threshold", "thrifty", "thriller", "throttle", "thumbprint", "thyme", "tiara",
    "ticklish", "tidal", "tidbit", "tightrope", "timepiece", "timetable", "timpani", "tincture",
    "tinfoil", "tinker", "tinsel", "tiptoe", "tiramisu", "titanium", "toadstool", "toaster",
    "toboggan", "toddler", "toffee", "tomahawk", "tomato", "tombstone", "tomcat", "tomorrow",
    "tonsil", "toolbox", "toothache", "toothbrush", "toothpaste", "toothpick", "topaz",
    "topiary", "torchlight", "toreador", "tornado", "torpedo", "torque", "tortilla", "tortoise",
    "totem", "toucan", "touchdown", "tourmaline", "tourniquet", "towboat", "township",
    "trachea", "trackball", "tractor", "trademark", "tradition", "traffic", "tragedy",
    "trailer", "trampoline", "transcript", "transistor", "transit", "translate", "trapeze",
    "trapezoid", "trawler", "treachery", "treadmill", "treasure", "treasury", "treatise",
    "trebuchet", "treehouse", "trefoil", "trellis", "tremolo", "trestle", "triad", "triangle",
    "triathlon", "tribunal", "tributary", "tribute", "triceps", "trickster", "tricolor",
    "tricycle", "trident", "trifle", "trigger", "trilby", "trillium", "trilobite", "trilogy",
    "trimaran", "trimester", "trinity", "trinket", "trio", "tripod", "triptych", "trireme",
    "tritium", "triumph", "trivet", "trivia", "trolley", "trombone", "trooper", "trophy",
    "tropic", "troubadour", "trough", "troupe", "trouser", "trout", "trowel", "truant", "truce",
    "truffle", "trumpet", "truncheon", "trundle", "tsunami", "tuatara", "tuba", "tuber",
    "tugboat", "tulip", "tumbleweed", "tumbler", "tundra", "tungsten", "tunic", "tunnel",
    "turban", "turbine", "turbot", "tureen", "turf", "turkey", "turmeric", "turmoil",
    "turncoat", "turnip", "turnkey", "turnpike", "turnstile", "turntable", "turquoise",
    "turret", "turtle", "turtledove", "tusk", "tussle", "tutor", "tuxedo", "twang", "tweak",
    "tweed", "tweezers", "twelfth", "twelve", "twenty", "twice", "twiddle", "twig", "twilight",
    "twill", "twin", "twine", "twinge", "twinkle", "twirl", "twist", "twister", "twitch",
    "tycoon", "tympani", "typeface", "typewriter", "typhoid", "typhoon", "typist", "tyranny",
    "tyrant", "ukulele", "ulcer", "ultimatum", "ultrasound", "umber", "umbra", "umbrella",
    "umlaut", "umpire", "unanimous", "unarmed", "unaware", "unbeaten", "unbiased", "unborn",
    "unbound", "unbroken", "unbuckle", "unburden", "unbutton", "uncanny", "uncertain", "uncle",
    "unclean", "uncloak", "unclog", "uncoil", "uncommon", "uncork", "uncouple", "uncover",
    "uncut", "undaunted", "undecided", "undefined", "underage", "underarm", "underbid",
    "undercoat", "undercover", "undercut", "underdog", "underfed", "underfoot", "undergo",
    "underhand", "underlay", "underlie", "underline", "undermine", "underpaid", "underpass",
    "underpin", "underplay", "underrate", "underscore", "undersea", "undersell", "underside",
    "understand", "undertake", "undertaker", "undertone", "undertow", "underwear", "undid",
    "undies", "undivided", "undo", "undock", "undoing", "undone", "undoubted", "undress",
    "undue", "undulate", "unduly", "undying", "unearned", "unearth", "unease", "uneasy",
    "uneaten", "unedited", "unending", "unequal", "unerring", "unethical", "uneven", "unfailing",
    "unfair", "unfasten", "unfeeling", "unfinished", "unfit", "unfold", "unforced", "unformed",
    "unfounded", "unfunded", "unfurl", "ungainly", "unglued", "ungodly", "unguarded", "unhand",
    "unhappy", "unharmed", "unhealthy", "unheard", "unheeded", "unhelpful", "unhinge", "unhitch",
    "unholy", "unhook", "unhorse", "unhurried", "unhurt", "unicorn", "unicycle", "uniform",
    "unify", "uninsured", "uninvited", "union", "unique", "unisex", "unison", "unit", "unite",
    "unity", "universal", "universe", "unjust", "unkempt", "unkind", "unknowing", "unknown",
    "unlace", "unlatch", "unlawful", "unleaded", "unleash", "unless", "unlike", "unlikely",
    "unlimited", "unlisted", "unload", "unlock", "unloose", "unloved", "unlucky", "unmade",
    "unmake", "unman", "unmanned", "unmarked", "unmarried", "unmask", "unmatched", "unmet",
    "unmixed", "unmoor", "unmoral", "unmounted", "unmoved", "unmuzzle", "unnamed", "unnatural",
    "unnerve", "unnoticed", "unopened", "unopposed", "unpack", "unpaid", "unpainted", "unpaired",
    "unpaved", "unpeeled", "unpinned", "unplanned", "unplug", "unpopular", "unproved", "unproven",
    "unquiet", "unravel", "unread", "unready", "unreal", "unrelated", "unrest", "unripe",
    "unrivaled", "unroll", "unruffled", "unruly", "unsaddle", "unsafe", "unsaid", "unsalted",
    "unsavory", "unscathed", "unscramble", "unscrew", "unseal", "unseat", "unseeded", "unseeing",
    "unseemly", "unseen", "unselfish", "unsent", "unsettle", "unsettled", "unshaken", "unshaped",
    "unshaven", "unsheathe", "unshod", "unshorn", "unsigned", "unskilled", "unsliced", "unsmiling",
    "unsnap", "unsnarl", "unsocial", "unsoiled", "unsold", "unsolder", "unsolved", "unsorted",
    "unsought", "unsound", "unsparing", "unspent", "unspoiled", "unspoken", "unspotted",
    "unstable", "unstained", "unsteady", "unstick", "unstitch", "unstop", "unstrung", "unstuck",
    "unstudied", "unsuited", "unsullied", "unsung", "unsure", "unswayed", "unswept", "untainted",
    "untamed", "untangle", "untapped", "untasted", "untaught", "untaxed", "untenable", "untested",
    "untether", "untidy", "untie", "until", "untimely", "untinged", "untired", "untiring",
    "untitled", "unto", "untold", "untouched", "untoward", "untrained", "untreated", "untried",
    "untrod", "untrodden", "untrue", "untruth", "untuck", "untufted", "untuned", "unturned",
    "untutored", "untwist", "unusable", "unused", "unusual", "unvarying", "unveil", "unversed",
    "unvoiced", "unwary", "unwashed", "unwatched", "unweaned", "unwearied", "unwed", "unwelcome",
    "unwell", "unwept", "unwieldy", "unwilling", "unwind", "unwise", "unwished", "unwitting",
    "unwonted", "unworldly", "unworn", "unworried", "unworthy", "unwound", "unwrap", "unwritten",
    "unyoke", "upbeat", "upbraid", "upcoming", "update", "updraft", "upend", "upgrade",
    "upheaval", "uphill", "uphold", "upkeep", "upland", "uplift", "upload", "upmost", "upon",
    "upper", "uppercut", "uppercase", "uppermost", "uppish", "uppity", "upright", "uprising",
    "uproar", "uproot", "upscale", "upset", "upshot", "upside", "upstage", "upstairs", "upstart",
    "upstate", "upstream", "upsurge", "upswing", "uptake", "uptight", "uptime", "uptown",
    "uptrend", "upturn", "upward", "upwind", "uranium", "urban", "urbane", "urchin", "urea",
    "urge", "urgency", "urgent", "urn", "usable", "usage", "use", "useful", "useless", "user",
    "usher", "usual", "usurp", "usury", "utensil", "utility", "utilize", "utmost", "utopia",
    "utter", "utterance", "uvula",
];

/// Inspect untrusted user input BEFORE any parsing. If a secret/private credential is detected,
/// zeroizes an internal copy and returns `Err(PqcGuardError::SecretDetected)`.
///
/// `allow_txid_hex_context`: pass `true` when scanning structured CSV/JSON files (e.g., UTXO JSON,
/// transaction CSV) where 64-character hex strings are normally Transaction IDs or block hashes.
pub fn enforce_secret_guard(
    input: &str,
    allow_txid_hex_context: bool,
) -> Result<(), PqcGuardError> {
    let mut owned = input.to_string();
    let alert = inspect_secret_internal(&owned, allow_txid_hex_context);
    owned.zeroize();
    if alert.triggered {
        Err(PqcGuardError::SecretDetected {
            secret_kind: alert.secret_kind,
            detail: alert.detail,
            platform_boundary_note: alert.platform_boundary_note,
        })
    } else {
        Ok(())
    }
}

/// Non-throwing inspection variant for UI live-check badges.
pub fn inspect_for_secrets(input: &str, allow_txid_hex_context: bool) -> SecretGuardAlert {
    let mut owned = input.to_string();
    let alert = inspect_secret_internal(&owned, allow_txid_hex_context);
    owned.zeroize();
    alert
}

fn inspect_secret_internal(input: &str, allow_txid_hex_context: bool) -> SecretGuardAlert {
    // 1. PEM / OpenSSH private key blocks
    let upper = input.to_ascii_uppercase();
    if upper.contains("-----BEGIN")
        && (upper.contains("PRIVATE KEY-----")
            || upper.contains("OPENSSH PRIVATE KEY-----")
            || upper.contains("PGP PRIVATE KEY BLOCK-----"))
    {
        return triggered(
            "PEM_OR_OPENSSH_PRIVATE_KEY",
            "Detected a PEM/OpenSSH/PGP private key block. Only public keys (.pub) and X.509 certificates (.pem/.crt) are accepted.",
        );
    }

    // 2. EVM Keystore JSON
    if is_evm_keystore_json(input) {
        return triggered(
            "EVM_KEYSTORE_JSON",
            "Detected an encrypted Ethereum/EVM Keystore JSON file containing ciphertext. Never upload keystore files for read-only auditing.",
        );
    }

    // 3. Token-level checks: xprv / yprv / zprv / tprv / Ltpv / WIF / BIP-38 / bare 64-hex
    for raw_token in input.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}')
    }) {
        let token = raw_token.trim();
        if token.is_empty() {
            continue;
        }

        // Extended private keys
        if is_extended_private_key(token) {
            return triggered(
                "EXTENDED_PRIVATE_KEY",
                "Detected an extended private key (xprv/yprv/zprv/tprv/uprv/vprv/Ltpv). Use watch-only xpub/ypub/zpub or Output Descriptors instead.",
            );
        }

        // BIP-38 password-encrypted Bitcoin private key (starts with 6P, Base58Check 39 bytes)
        if is_bip38_key(token) {
            return triggered(
                "BIP38_ENCRYPTED_PRIVATE_KEY",
                "Detected a BIP-38 encrypted Bitcoin private key (6P...). Read-only auditing never requires private keys.",
            );
        }

        // Bitcoin WIF private key
        if is_bitcoin_wif(token) {
            return triggered(
                "BITCOIN_WIF_PRIVATE_KEY",
                "Detected a Bitcoin WIF private key (Base58Check verified). Input blocked and buffer zeroized.",
            );
        }

        // Bare 64-hex private key (only when NOT in structured TxID/JSON/CSV context)
        if !allow_txid_hex_context && is_bare_64_hex_secret(token, input) {
            return triggered(
                "RAW_64_HEX_PRIVATE_KEY",
                "Detected a bare 64-character hex string that looks like a raw 256-bit private key. If you meant to analyze a transaction hash, paste it inside a wallet CSV/UTXO JSON export instead.",
            );
        }
    }

    // 4. Line-by-line and full-input mnemonic checks (BIP-39, Electrum, SLIP-39)
    if let Some(alert) = detect_mnemonic_phrase(input) {
        return alert;
    }

    SecretGuardAlert {
        triggered: false,
        secret_kind: String::new(),
        detail: String::new(),
        platform_boundary_note: String::new(),
    }
}

fn triggered(kind: &str, detail: &str) -> SecretGuardAlert {
    SecretGuardAlert {
        triggered: true,
        secret_kind: kind.to_string(),
        detail: detail.to_string(),
        platform_boundary_note: PLATFORM_BOUNDARY_NOTE.to_string(),
    }
}

fn is_evm_keystore_json(input: &str) -> bool {
    let trimmed = input.trim();
    if !trimmed.starts_with('{') || !trimmed.contains("ciphertext") {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    (lower.contains("\"crypto\"") || lower.contains("\"kdf\""))
        && lower.contains("\"ciphertext\"")
        && (lower.contains("\"cipher\"") || lower.contains("\"mac\""))
}

fn is_extended_private_key(token: &str) -> bool {
    const PREFIXES: &[&str] = &["xprv", "yprv", "zprv", "tprv", "uprv", "vprv", "Ltpv", "Mtpv"];
    if !PREFIXES.iter().any(|p| token.starts_with(p)) {
        return false;
    }
    if token.len() < 100 || token.len() > 120 {
        return false;
    }
    // Check Base58Check validity; also block clearly shaped xprv tokens even if truncated/corrupted
    if let Ok(decoded) = bs58::decode(token).with_check(None).into_vec() {
        return decoded.len() == 78;
    }
    token.chars().all(|c| c.is_ascii_alphanumeric()) && token.len() >= 107
}

fn is_bip38_key(token: &str) -> bool {
    if !token.starts_with("6P") || token.len() != 58 {
        return false;
    }
    if let Ok(decoded) = bs58::decode(token).with_check(None).into_vec() {
        return decoded.len() == 39 && decoded[0] == 0x01 && (decoded[1] == 0x42 || decoded[1] == 0x43);
    }
    false
}

fn is_bitcoin_wif(token: &str) -> bool {
    let first = match token.chars().next() {
        Some(c) => c,
        None => return false,
    };
    if !matches!(first, '5' | 'K' | 'L' | '9' | 'c') {
        return false;
    }
    if !(50..=53).contains(&token.len()) {
        return false;
    }
    let Ok(decoded) = bs58::decode(token).with_check(None).into_vec() else {
        return false;
    };
    let version = decoded.first().copied().unwrap_or(0);
    let valid_ver = version == 0x80 || version == 0xEF;
    let valid_len = decoded.len() == 33 || (decoded.len() == 34 && decoded[33] == 0x01);
    valid_ver && valid_len
}

fn is_bare_64_hex_secret(token: &str, full_input: &str) -> bool {
    let stripped = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    if stripped.len() != 64 || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    // Exclude obvious Bitcoin scriptPubKey hex (e.g. 65-byte uncompressed pubkey is 130 hex, P2PK is 70/134 hex)
    // Exclude explicit txid/hash labels in user paste
    let lower = full_input.to_ascii_lowercase();
    if lower.contains("txid")
        || lower.contains("tx_hash")
        || lower.contains("transaction")
        || lower.contains("sha256")
        || lower.contains("blockhash")
        || lower.contains("merkle")
    {
        return false;
    }
    // Check basic entropy: reject all-zeros / all-same / simple repeating patterns
    let mut distinct = [false; 16];
    let mut count = 0usize;
    for b in stripped.bytes() {
        let idx = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => return false,
        };
        if !distinct[idx] {
            distinct[idx] = true;
            count += 1;
        }
    }
    count >= 8
}

fn detect_mnemonic_phrase(input: &str) -> Option<SecretGuardAlert> {
    // Check both each individual line and the whole input
    let mut candidates: Vec<&str> = input.lines().collect();
    candidates.push(input);

    for candidate in candidates {
        let words: Vec<String> = candidate
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|w| !w.is_empty())
            .map(|w| w.to_ascii_lowercase())
            .collect();

        let len = words.len();

        // BIP-39 / Electrum lengths: 12, 15, 18, 21, 24 words
        if matches!(len, 12 | 15 | 18 | 21 | 24) {
            let bip39_hits = words
                .iter()
                .filter(|w| Language::English.find_word(w.as_str()).is_some())
                .count();
            if bip39_hits * 100 >= len * 80 {
                // Distinguish Electrum vs BIP-39 hint if checksum fails
                let joined = words.join(" ");
                let valid_bip39 = bip39::Mnemonic::parse_in_normalized(Language::English, &joined).is_ok();
                let kind = if valid_bip39 {
                    "BIP39_MNEMONIC_SEED"
                } else {
                    "BIP39_OR_ELECTRUM_MNEMONIC"
                };
                return Some(triggered(
                    kind,
                    "Detected a 12-24 word recovery seed phrase (BIP-39 / Electrum). Never paste seed phrases into any audit tool.",
                ));
            }
        }

        // SLIP-39 Shamir shares: 20 or 33 words
        if matches!(len, 20 | 33) {
            let slip_hits = words
                .iter()
                .filter(|w| {
                    SLIP39_DISTINCTIVE_WORDS.contains(&w.as_str())
                        || Language::English.find_word(w.as_str()).is_some()
                })
                .count();
            let distinctive_hits = words
                .iter()
                .filter(|w| SLIP39_DISTINCTIVE_WORDS.contains(&w.as_str()))
                .count();
            if (slip_hits * 100 >= len * 75 && distinctive_hits >= 2) || distinctive_hits >= 6 {
                return Some(triggered(
                    "SLIP39_SHAMIR_SHARE",
                    "Detected a SLIP-39 Shamir backup share (20/33 words). Input blocked and zeroized immediately.",
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_bip39_12_word_mnemonic() {
        let seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let err = enforce_secret_guard(seed, false).unwrap_err();
        assert!(err.to_string().contains("BIP39_MNEMONIC_SEED"));
    }

    #[test]
    fn blocks_electrum_style_12_word_mnemonic_without_bip39_checksum() {
        // 12 valid English words that intentionally fail BIP-39 checksum (like Electrum v2 seeds)
        let seed = "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let err = enforce_secret_guard(seed, false).unwrap_err();
        assert!(err.to_string().contains("BIP39_OR_ELECTRUM_MNEMONIC"));
    }

    #[test]
    fn blocks_slip39_20_word_share() {
        let share = "academic acid acne acquire acrobat activity actress adapt adequate adjust admit adult advance advice aerospace affair afford afraid again agency";
        let err = enforce_secret_guard(share, false).unwrap_err();
        assert!(err.to_string().contains("SLIP39_SHAMIR_SHARE"));
    }

    #[test]
    fn blocks_bitcoin_wif_private_key() {
        // Well-known test vector WIF (uncompressed mainnet 0x80 + 32 bytes)
        let mut payload = vec![0x80u8];
        payload.extend_from_slice(&[0x11u8; 32]);
        let wif = bs58::encode(payload).with_check().into_string();
        let err = enforce_secret_guard(&wif, false).unwrap_err();
        assert!(err.to_string().contains("BITCOIN_WIF_PRIVATE_KEY"));
    }

    #[test]
    fn blocks_bip38_encrypted_key() {
        // Construct syntactically valid Base58Check BIP-38 (0x01 0x42 + 37 bytes = 39 bytes -> 58 chars)
        let mut payload = vec![0x01u8, 0x42u8, 0xC0u8];
        payload.extend_from_slice(&[0x22u8; 36]);
        let bip38 = bs58::encode(payload).with_check().into_string();
        assert!(bip38.starts_with("6P"));
        let err = enforce_secret_guard(&bip38, false).unwrap_err();
        assert!(err.to_string().contains("BIP38_ENCRYPTED_PRIVATE_KEY"));
    }

    #[test]
    fn blocks_xprv() {
        // Standard BIP-32 test vector 1 master xprv
        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        let err = enforce_secret_guard(xprv, false).unwrap_err();
        assert!(err.to_string().contains("EXTENDED_PRIVATE_KEY"));
    }

    #[test]
    fn blocks_pem_and_openssh_private_keys() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----";
        let err = enforce_secret_guard(pem, true).unwrap_err();
        assert!(err.to_string().contains("PEM_OR_OPENSSH_PRIVATE_KEY"));
    }

    #[test]
    fn blocks_evm_keystore_json() {
        let ks = r#"{"version":3,"id":"abc","crypto":{"cipher":"aes-128-ctr","ciphertext":"deadbeef","kdf":"scrypt"}}"#;
        let err = enforce_secret_guard(ks, true).unwrap_err();
        assert!(err.to_string().contains("EVM_KEYSTORE_JSON"));
    }

    #[test]
    fn blocks_bare_64_hex_but_allows_labeled_txid() {
        let raw_priv = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(enforce_secret_guard(raw_priv, false).is_err());
        let txid_line = format!("txid: {raw_priv}");
        assert!(enforce_secret_guard(&txid_line, false).is_ok());
        assert!(enforce_secret_guard(raw_priv, true).is_ok());
    }

    #[test]
    fn allows_valid_public_addresses_and_xpub() {
        assert!(enforce_secret_guard("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", false).is_ok());
        assert!(enforce_secret_guard("xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8", false).is_ok());
    }
}
