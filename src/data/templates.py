"""Request templates for the simulated application. All output is synthetic.

Each template is a family: it is never split across train/validation/test.
A template returns a body (dict). `hard` marks benign requests that look odd
and attacks that stay close to the schema.
"""
from __future__ import annotations

import random

NAMES = ["alice", "john", "priya", "ravi", "meena", "arjun", "sara", "david", "li", "fatima", "kiran", "noah", "emma", "vikram", "anita", "omar"]
WORDS = ["laptop", "phone", "chair", "desk", "camera", "shoes", "watch", "bottle", "lamp", "router", "keyboard", "monitor", "bag", "mixer"]
CATEGORIES = ["electronics", "furniture", "kitchen", "sports", "books", "toys", "fashion"]
CITIES = ["Chennai", "Mumbai", "Pune", "Delhi", "Kochi", "Hyderabad", "Mysuru", "Salem"]
STATUSES = ["active", "pending", "shipped", "archived", "draft"]


def word(r: random.Random) -> str:
    return r.choice(WORDS)


def user(r):
    return r.choice(NAMES) + str(r.randint(1, 999)) if r.random() < 0.7 else r.choice(NAMES)


def password(r):
    base = r.choice(NAMES).title() + r.choice(["@", "#", "!", "_", "$", "&"]) + str(r.randint(10, 99999))
    return base if r.random() < 0.9 else base + r.choice(["$$", "||", "';", "%20", "=="])


def email(r):
    return f"{user(r)}@{r.choice(['example.com', 'mail.test', 'uni.example.org'])}"


def price(r):
    return r.choice([r.randint(1, 500), r.randint(500, 90000), round(r.uniform(5, 900), 2)])


def pick(r, items, low=1, high=3):
    return r.sample(items, r.randint(low, high))


def regex_prefix(r):
    return "^" + r.choice(WORDS)[: r.randint(1, 4)]


def creds(r, **override):
    return {"username": user(r), "password": password(r), **override}


def flt(query, r, **extra):
    body = {"filter": query}
    if r.random() < 0.3:
        body["limit"] = r.choice([10, 20, 50])
    if r.random() < 0.2:
        body["sort"] = r.choice(["price", "-price", "name", "rating"])
    body.update(extra)
    return body


# ---------------------------------------------------------------- benign
BENIGN = {
    "login": {
        "login_plain": lambda r: creds(r),
        "login_email": lambda r: creds(r, username=email(r)),
        "login_simple_password": lambda r: creds(r, password=r.choice(["qwerty", "letmein", "password123", "123456", "admin123"])),
        "login_staff": lambda r: creds(r, username=r.choice(["admin", "root", "support", "manager"])),
    },
    "search": {
        "search_text": lambda r: {"q": word(r) + r.choice(["", " red", " 2 pack", " for office"])},
        "search_text_page": lambda r: {"q": word(r), "page": r.randint(1, 9)},
        "search_category": lambda r: {"q": word(r), "category": r.choice(CATEGORIES)},
        "search_category_in": lambda r: {"category": {"$in": pick(r, CATEGORIES)}},
        "search_price_min": lambda r: {"q": word(r), "price": {"$gt": price(r)}},
        "search_price_range": lambda r: {"price": {"$gte": r.randint(1, 100), "$lte": r.randint(101, 5000)}},
        "search_price_max": lambda r: {"category": r.choice(CATEGORIES), "price": {"$lt": price(r)}},
        "search_tags": lambda r: {"q": word(r), "tags": pick(r, WORDS)},
    },
    "profile": {
        "profile_basic": lambda r: {"name": r.choice(NAMES).title(), "email": email(r)},
        "profile_age": lambda r: {"name": r.choice(NAMES).title(), "age": r.randint(18, 70)},
        "profile_bio": lambda r: {"bio": f"I like {word(r)}s and {word(r)}s. Based in {r.choice(CITIES)}."},
        "profile_address": lambda r: {"address": {"street": f"{r.randint(1, 300)} Main Road", "city": r.choice(CITIES), "zip": str(r.randint(600000, 699999))}},
        "profile_interests": lambda r: {"interests": pick(r, WORDS)},
        "profile_full": lambda r: {"name": r.choice(NAMES).title(), "email": email(r), "age": r.randint(18, 70), "bio": f"Student from {r.choice(CITIES)}"},
    },
    "filter": {
        "filter_equal": lambda r: flt({"category": r.choice(CATEGORIES)}, r),
        "filter_price_gt": lambda r: flt({"category": r.choice(CATEGORIES), "price": {"$gt": price(r)}}, r),
        "filter_price_range": lambda r: flt({"price": {"$gte": r.randint(1, 100), "$lt": r.randint(101, 5000)}}, r),
        "filter_status_ne": lambda r: flt({"status": {"$ne": r.choice(STATUSES)}}, r),
        "filter_category_in": lambda r: flt({"category": {"$in": pick(r, CATEGORIES)}}, r),
        "filter_status_nin": lambda r: flt({"status": {"$nin": pick(r, STATUSES, 1, 2)}}, r),
        "filter_name_regex": lambda r: flt({"name": {"$regex": regex_prefix(r)}}, r),
        "filter_name_regex_flags": lambda r: flt({"name": {"$regex": word(r), "$options": "i"}}, r),
        "filter_or": lambda r: flt({"$or": [{"category": r.choice(CATEGORIES)}, {"rating": {"$gte": r.randint(1, 5)}}]}, r),
        "filter_and": lambda r: flt({"$and": [{"price": {"$gt": r.randint(1, 200)}}, {"in_stock": True}]}, r),
        "filter_stock_age": lambda r: flt({"in_stock": r.choice([True, False]), "age": {"$gt": r.randint(1, 60)}}, r),
        "filter_exists": lambda r: flt({"status": {"$exists": True}, "city": r.choice(CITIES)}, r),
    },
}

# Legitimate but irregular requests: they should be allowed, and may well not be.
HARD_BENIGN = {
    "login": {
        "hb_login_remember": lambda r: creds(r, remember=True),
        "hb_login_numeric_pin": lambda r: creds(r, password=r.randint(1000, 999999)),
        "hb_login_csrf": lambda r: creds(r, csrf_token="%032x" % r.getrandbits(128)),
    },
    "search": {
        "hb_search_operator_question": lambda r: {"q": r.choice(["how to use $ne in mongodb", "$gt vs $gte explained", "mongodb $regex tutorial", "what is $where"])},
        "hb_search_code_question": lambda r: {"q": r.choice(["return true; javascript", "this.name is undefined", "function() not working", "x || 1==1 meaning"])},
        "hb_search_string_price": lambda r: {"q": word(r), "price": str(price(r))},
        "hb_search_tracking": lambda r: {"q": word(r), "utm_source": r.choice(["newsletter", "ads"])},
        "hb_search_category_array": lambda r: {"category": pick(r, CATEGORIES, 2, 3)},
    },
    "profile": {
        "hb_profile_developer_bio": lambda r: {"bio": r.choice(["I write function(x) { return x; } for fun", "DBA: db.users.find() all day", "Coffee || tea; mostly tea", "Fan of $5 deals & 'quotes'"])},
        "hb_profile_string_age": lambda r: {"name": r.choice(NAMES).title(), "age": str(r.randint(18, 70))},
        "hb_profile_nested_name": lambda r: {"name": {"first": r.choice(NAMES).title(), "last": r.choice(NAMES).title()}},
        "hb_profile_extra": lambda r: {"name": r.choice(NAMES).title(), "theme": r.choice(["dark", "light"])},
    },
    "filter": {
        "hb_filter_string_number": lambda r: flt({"price": {"$gt": str(r.randint(1, 500))}}, r),
        "hb_filter_extra_param": lambda r: flt({"category": r.choice(CATEGORIES)}, r, view="grid"),
        "hb_filter_unlisted_field": lambda r: flt({"brand": word(r).title()}, r),
        "hb_filter_name_punct": lambda r: flt({"name": r.choice(["Men's Shoes", "A/C Remote (v2)", "USB-C || Lightning", "50% off; today"])}, r),
    },
}

# ---------------------------------------------------------------- attacks: (attack_type, builder)
BREAKOUT = [
    "' || '1'=='1", "';return true;var x='", "'; sleep(5000);'", "' && this.password.match(/.*/)//",
    "1';while(true){}//", "\" || this.isAdmin==true || \"", "'; return this.password.length>0; //",
    "a'||'a", "x' || 1 == 1 //", "';var d=new Date();do{}while(new Date()-d<5000);'",
]


def _admin(r):
    return r.choice(["admin", "root", "administrator", user(r)])


ATTACKS = {
    "login": {
        "a_login_password_ne": ("ne_eq", lambda r: {"username": _admin(r), "password": {"$ne": r.choice(["", None, "x", 1])}}),
        "a_login_both_ne": ("ne_eq", lambda r: {"username": {"$ne": r.choice([None, "", "x"])}, "password": {"$ne": r.choice([None, "", "x"])}}),
        "a_login_gt_empty": ("range", lambda r: {"username": _admin(r), "password": {"$gt": ""}}),
        "a_login_range_both": ("range", lambda r: {"username": {"$gt": ""}, "password": {"$gte": ""}}),
        "a_login_regex_probe": ("regex", lambda r: {"username": _admin(r), "password": {"$regex": "^" + r.choice("abcdefgh0123456789")}}),
        "a_login_regex_user": ("regex", lambda r: {"username": {"$regex": "^" + r.choice(["adm", "ro", "su"])}, "password": password(r)}),
        "a_login_in_admins": ("membership", lambda r: {"username": {"$in": ["admin", "root", "superuser"][: r.randint(2, 3)]}, "password": r.choice(["password", "123456", "admin"])}),
        "a_login_nin": ("membership", lambda r: {"username": _admin(r), "password": {"$nin": ["", "x"]}}),
        "a_login_exists": ("element", lambda r: {"username": {"$exists": True}, "password": {"$exists": True}}),
        "a_login_or": ("logical", lambda r: {"$or": [{"username": _admin(r)}, {"isAdmin": True}], "password": password(r)}),
        "a_login_where": ("javascript", lambda r: {"username": _admin(r), "$where": r.choice(["1 == 1", "this.password.length > 0", "return true"])}),
        "a_login_breakout": ("javascript", lambda r: {"username": r.choice(BREAKOUT), "password": password(r)}),
    },
    "search": {
        "a_search_q_ne": ("ne_eq", lambda r: {"q": {"$ne": r.choice([None, "", "x"])}}),
        "a_search_category_ne": ("ne_eq", lambda r: {"q": word(r), "category": {"$ne": r.choice(CATEGORIES)}}),
        "a_search_q_gt": ("range", lambda r: {"q": {"$gt": ""}}),
        "a_search_price_string_gt": ("range", lambda r: {"price": {"$gt": ""}}),
        "a_search_q_regex": ("regex", lambda r: {"q": {"$regex": r.choice([".*", "^", "(a+)+$"])}}),
        "a_search_q_in": ("membership", lambda r: {"q": {"$in": [word(r), None, ""]}}),
        "a_search_exists": ("element", lambda r: {"q": {"$exists": True}}),
        "a_search_or": ("logical", lambda r: {"$or": [{"q": word(r)}, {"hidden": True}]}),
        "a_search_where": ("javascript", lambda r: {"q": word(r), "$where": r.choice(["sleep(5000) || true", "this.hidden == true", "1 == 1"])}),
        "a_search_breakout": ("javascript", lambda r: {"q": r.choice(BREAKOUT)}),
    },
    "profile": {
        "a_profile_email_ne": ("ne_eq", lambda r: {"email": {"$ne": None}, "name": r.choice(NAMES).title()}),
        "a_profile_age_gt": ("range", lambda r: {"age": {"$gt": 0}}),
        "a_profile_email_regex": ("regex", lambda r: {"email": {"$regex": r.choice([".*", "^admin", "@"])}}),
        "a_profile_name_in": ("membership", lambda r: {"name": {"$in": ["admin", "root"]}}),
        "a_profile_name_exists": ("element", lambda r: {"name": {"$exists": True}, "bio": word(r)}),
        "a_profile_or": ("logical", lambda r: {"$or": [{"email": email(r)}, {"isAdmin": True}]}),
        "a_profile_set_role": ("logical", lambda r: {"name": r.choice(NAMES).title(), "$set": {"role": "admin"}}),
        "a_profile_address_ne": ("ne_eq", lambda r: {"address": {"city": {"$ne": r.choice(CITIES)}}}),
        "a_profile_where": ("javascript", lambda r: {"name": r.choice(NAMES), "$where": "this.isAdmin == true"}),
        "a_profile_breakout": ("javascript", lambda r: {"name": r.choice(BREAKOUT)}),
    },
    "filter": {
        "a_filter_password_ne": ("ne_eq", lambda r: flt({"password": {"$ne": r.choice([None, ""])}}, r)),
        "a_filter_role_eq": ("ne_eq", lambda r: flt({"category": r.choice(CATEGORIES), "role": {"$eq": "admin"}}, r)),
        "a_filter_price_string_gt": ("range", lambda r: flt({"price": {"$gt": ""}}, r)),
        "a_filter_token_range": ("range", lambda r: flt({"reset_token": {"$gt": ""}}, r)),
        "a_filter_redos": ("regex", lambda r: flt({"name": {"$regex": r.choice(["(a+)+$", "(x*)*y", "([a-z]+)+9"])}}, r)),
        "a_filter_regex_secret": ("regex", lambda r: flt({"password": {"$regex": "^" + r.choice("abcdef123")}}, r)),
        "a_filter_nin_owner": ("membership", lambda r: flt({"owner": {"$nin": [user(r)]}}, r)),
        "a_filter_exists_secret": ("element", lambda r: flt({r.choice(["password", "apiKey", "ssn"]): {"$exists": True}}, r)),
        "a_filter_or_admin": ("logical", lambda r: flt({"$or": [{"category": r.choice(CATEGORIES)}, {"isAdmin": True}]}, r)),
        "a_filter_or_empty": ("logical", lambda r: flt({"$or": [{}, {"hidden": {"$ne": False}}]}, r)),
        "a_filter_where": ("javascript", lambda r: flt({"$where": r.choice(["this.price > 0 || true", "sleep(5000)", "this.owner != 'me'"])}, r)),
        "a_filter_name_breakout": ("javascript", lambda r: flt({"name": r.choice(BREAKOUT)}, r)),
    },
}
