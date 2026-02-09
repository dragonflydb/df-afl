#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import random
import os
import string

# Constants
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DICT_FILE = os.path.join(SCRIPT_DIR, "redis.dict")
INPUT_DIR = os.path.join(SCRIPT_DIR, "input")

# Redis connection defaults (from environment variables)
REDIS_HOST = os.getenv("REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))

# Special characters to include in fuzzing
SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:'\",.<>/?\\"
ESCAPED_CHARS = [r"\\", r"\n", r"\r", r"\t", r"\"", r"\'", r"\0", r"\a", r"\b", r"\f", r"\v"]

# Mix ratio between dictionary values and generated values (0-1)
# 0: only generated values, 1: only dictionary values when available
DICT_MIX_RATIO = 0.5  # Default value
_dict_mix_ratio_env = os.getenv("DICT_MIX_RATIO")
if _dict_mix_ratio_env is not None:
    try:
        _parsed_ratio = float(_dict_mix_ratio_env)
        if 0.0 <= _parsed_ratio <= 1.0:
            DICT_MIX_RATIO = _parsed_ratio
        else:
            print(
                f"Warning: DICT_MIX_RATIO environment variable value '{_dict_mix_ratio_env}' is out of range [0.0, 1.0]. Using default {DICT_MIX_RATIO}."
            )
    except ValueError:
        print(
            f"Warning: Invalid DICT_MIX_RATIO environment variable value '{_dict_mix_ratio_env}'. Must be a float. Using default {DICT_MIX_RATIO}."
        )

# List of supported Redis commands with parameters
REDIS_COMMANDS = {
    # ACL commands
    "ACL CAT": {"args": [], "optional_args": ["categoryname"]},
    "ACL DELUSER": {"args": ["username"], "optional_args": ["username ..."]},
    "ACL DRYRUN": {"args": ["username", "command"], "optional_args": ["arg", "arg ..."]},
    "ACL GENPASS": {"args": [], "optional_args": ["bits"]},
    "ACL GETUSER": {"args": ["username"], "optional_args": []},
    "ACL LIST": {"args": [], "optional_args": []},
    "ACL LOAD": {"args": [], "optional_args": []},
    "ACL LOG": {"args": [], "optional_args": ["count", "RESET"]},
    "ACL SAVE": {"args": [], "optional_args": []},
    "ACL SETUSER": {"args": ["username"], "optional_args": ["rule", "rule ..."]},
    "ACL USERS": {"args": [], "optional_args": []},
    "ACL WHOAMI": {"args": [], "optional_args": []},
    # General commands
    "PING": {"args": [], "optional_args": []},
    "ECHO": {"args": ["message"], "optional_args": []},
    "INFO": {"args": [], "optional_args": ["section"]},
    "TIME": {"args": [], "optional_args": []},
    "QUIT": {"args": [], "optional_args": []},
    # Key operations commands
    "DEL": {"args": ["key"], "optional_args": ["key ..."]},
    "EXISTS": {"args": ["key"], "optional_args": ["key ..."]},
    "EXPIRE": {"args": ["key", "seconds"], "optional_args": ["NX|XX|GT|LT"]},
    "EXPIREAT": {"args": ["key", "unix-time"], "optional_args": ["NX|XX|GT|LT"]},
    "EXPIRETIME": {"args": ["key"], "optional_args": []},
    "PEXPIRE": {"args": ["key", "milliseconds"], "optional_args": ["NX|XX|GT|LT"]},
    "PEXPIREAT": {"args": ["key", "unix-time-ms"], "optional_args": ["NX|XX|GT|LT"]},
    "PEXPIRETIME": {"args": ["key"], "optional_args": []},
    "TTL": {"args": ["key"], "optional_args": []},
    "PTTL": {"args": ["key"], "optional_args": []},
    "PERSIST": {"args": ["key"], "optional_args": []},
    "TYPE": {"args": ["key"], "optional_args": []},
    "RENAME": {"args": ["key", "newkey"], "optional_args": []},
    "RENAMENX": {"args": ["key", "newkey"], "optional_args": []},
    "KEYS": {"args": ["pattern"], "optional_args": []},
    "SCAN": {"args": ["cursor"], "optional_args": ["MATCH pattern", "COUNT count"]},
    "COPY": {"args": ["source", "destination"], "optional_args": ["DB index", "REPLACE"]},
    "DUMP": {"args": ["key"], "optional_args": []},
    "RESTORE": {
        "args": ["key", "ttl", "serialized-value"],
        "optional_args": ["REPLACE", "ABSTTL", "IDLETIME seconds", "FREQ frequency"],
    },
    "TOUCH": {"args": ["key"], "optional_args": ["key ..."]},
    "UNLINK": {"args": ["key"], "optional_args": ["key ..."]},
    "RANDOMKEY": {"args": [], "optional_args": []},
    "OBJECT ENCODING": {"args": ["key"], "optional_args": []},
    "OBJECT HELP": {"args": [], "optional_args": []},
    "OBJECT FREQ": {"args": ["key"], "optional_args": []},
    "OBJECT IDLETIME": {"args": ["key"], "optional_args": []},
    "OBJECT REFCOUNT": {"args": ["key"], "optional_args": []},
    "SORT": {
        "args": ["key"],
        "optional_args": [
            "BY pattern",
            "LIMIT offset count",
            "GET pattern",
            "ASC|DESC",
            "ALPHA",
            "STORE destination",
        ],
    },
    "MOVE": {"args": ["key", "db"], "optional_args": []},
    # Dragonfly-specific generic commands
    "STICK": {"args": ["key"], "optional_args": ["key ..."]},
    "DELEX": {"args": ["key"], "optional_args": ["key ..."]},
    "FIELDEXPIRE": {"args": ["key", "seconds"], "optional_args": ["field", "field ..."]},
    "FIELDTTL": {"args": ["key"], "optional_args": ["field", "field ..."]},
    # String operations commands
    "SET": {
        "args": ["key", "value"],
        "optional_args": ["EX seconds", "PX milliseconds", "EXAT unix-time", "PXAT unix-time-ms", "NX|XX", "KEEPTTL", "GET"],
    },
    "GET": {"args": ["key"], "optional_args": []},
    "GETDEL": {"args": ["key"], "optional_args": []},
    "GETEX": {
        "args": ["key"],
        "optional_args": ["EX seconds", "PX milliseconds", "EXAT unix-time", "PXAT unix-time-ms", "PERSIST"],
    },
    "GETSET": {"args": ["key", "value"], "optional_args": []},
    "MGET": {"args": ["key"], "optional_args": ["key ..."]},
    "MSET": {"args": ["key value"], "optional_args": ["key value ..."]},
    "MSETNX": {"args": ["key value"], "optional_args": ["key value ..."]},
    "SETEX": {"args": ["key", "seconds", "value"], "optional_args": []},
    "PSETEX": {"args": ["key", "milliseconds", "value"], "optional_args": []},
    "SETNX": {"args": ["key", "value"], "optional_args": []},
    "INCR": {"args": ["key"], "optional_args": []},
    "INCRBY": {"args": ["key", "increment"], "optional_args": []},
    "INCRBYFLOAT": {"args": ["key", "float_increment"], "optional_args": []},
    "DECR": {"args": ["key"], "optional_args": []},
    "DECRBY": {"args": ["key", "decrement"], "optional_args": []},
    "APPEND": {"args": ["key", "value"], "optional_args": []},
    "PREPEND": {"args": ["key", "value"], "optional_args": []},
    "STRLEN": {"args": ["key"], "optional_args": []},
    "GETRANGE": {"args": ["key", "start", "end"], "optional_args": []},
    "SUBSTR": {"args": ["key", "start", "end"], "optional_args": []},
    "SETRANGE": {"args": ["key", "offset", "value"], "optional_args": []},
    # List operations commands
    "LPUSH": {"args": ["key", "element"], "optional_args": ["element ..."]},
    "LPUSHX": {"args": ["key", "element"], "optional_args": ["element ..."]},
    "RPUSH": {"args": ["key", "element"], "optional_args": ["element ..."]},
    "RPUSHX": {"args": ["key", "element"], "optional_args": ["element ..."]},
    "LPOP": {"args": ["key"], "optional_args": ["count"]},
    "RPOP": {"args": ["key"], "optional_args": ["count"]},
    "LLEN": {"args": ["key"], "optional_args": []},
    "LPOS": {"args": ["key", "element"], "optional_args": ["RANK rank", "COUNT count", "MAXLEN maxlen"]},
    "LRANGE": {"args": ["key", "start", "stop"], "optional_args": []},
    "LINDEX": {"args": ["key", "index"], "optional_args": []},
    "LINSERT": {"args": ["key", "BEFORE|AFTER", "pivot", "element"], "optional_args": []},
    "LSET": {"args": ["key", "index", "element"], "optional_args": []},
    "LTRIM": {"args": ["key", "start", "stop"], "optional_args": []},
    "LREM": {"args": ["key", "count", "element"], "optional_args": []},
    "LMOVE": {"args": ["source", "destination", "LEFT|RIGHT", "LEFT|RIGHT"], "optional_args": []},
    "LMPOP": {"args": ["numkeys", "key", "LEFT|RIGHT"], "optional_args": ["COUNT count"]},
    "BLPOP": {"args": ["key", "timeout"], "optional_args": ["key ..."]},
    "BRPOP": {"args": ["key", "timeout"], "optional_args": ["key ..."]},
    "BLMOVE": {"args": ["source", "destination", "LEFT|RIGHT", "LEFT|RIGHT", "timeout"], "optional_args": []},
    "BLMPOP": {"args": ["timeout", "numkeys", "key", "LEFT|RIGHT"], "optional_args": ["COUNT count"]},
    "BRPOPLPUSH": {"args": ["source", "destination", "timeout"], "optional_args": []},
    "RPOPLPUSH": {"args": ["source", "destination"], "optional_args": []},
    # Hash operations commands
    "HSET": {"args": ["key", "field", "value"], "optional_args": ["field value ..."]},
    "HSETNX": {"args": ["key", "field", "value"], "optional_args": []},
    "HGET": {"args": ["key", "field"], "optional_args": []},
    "HMGET": {"args": ["key", "field"], "optional_args": ["field ..."]},
    "HGETALL": {"args": ["key"], "optional_args": []},
    "HDEL": {"args": ["key", "field"], "optional_args": ["field ..."]},
    "HEXISTS": {"args": ["key", "field"], "optional_args": []},
    "HLEN": {"args": ["key"], "optional_args": []},
    "HKEYS": {"args": ["key"], "optional_args": []},
    "HVALS": {"args": ["key"], "optional_args": []},
    "HINCRBY": {"args": ["key", "field", "increment"], "optional_args": []},
    "HINCRBYFLOAT": {"args": ["key", "field", "float_increment"], "optional_args": []},
    "HRANDFIELD": {"args": ["key"], "optional_args": ["count", "WITHVALUES"]},
    "HMSET": {"args": ["key", "field", "value"], "optional_args": ["field value ..."]},
    "HSCAN": {"args": ["key", "cursor"], "optional_args": ["MATCH pattern", "COUNT count"]},
    # Set operations commands
    "SADD": {"args": ["key", "member"], "optional_args": ["member ..."]},
    "SREM": {"args": ["key", "member"], "optional_args": ["member ..."]},
    "SISMEMBER": {"args": ["key", "member"], "optional_args": []},
    "SMEMBERS": {"args": ["key"], "optional_args": []},
    "SCARD": {"args": ["key"], "optional_args": []},
    "SPOP": {"args": ["key"], "optional_args": ["count"]},
    "SRANDMEMBER": {"args": ["key"], "optional_args": ["count"]},
    "SINTER": {"args": ["key"], "optional_args": ["key ..."]},
    "SUNION": {"args": ["key"], "optional_args": ["key ..."]},
    "SDIFF": {"args": ["key"], "optional_args": ["key ..."]},
    "SMISMEMBER": {"args": ["key", "member"], "optional_args": ["member ..."]},
    "SINTERCARD": {"args": ["numkeys", "key"], "optional_args": ["key ...", "LIMIT limit"]},
    "SMOVE": {"args": ["source", "destination", "member"], "optional_args": []},
    "SINTERSTORE": {"args": ["destination", "key"], "optional_args": ["key ..."]},
    "SUNIONSTORE": {"args": ["destination", "key"], "optional_args": ["key ..."]},
    "SDIFFSTORE": {"args": ["destination", "key"], "optional_args": ["key ..."]},
    "SADDEX": {"args": ["key", "seconds", "member"], "optional_args": ["member ..."]},
    "SSCAN": {"args": ["key", "cursor"], "optional_args": ["MATCH pattern", "COUNT count"]},
    # Sorted set operations commands
    "ZADD": {"args": ["key", "score", "member"], "optional_args": ["NX|XX", "score member ..."]},
    "ZREM": {"args": ["key", "member"], "optional_args": ["member ..."]},
    "ZRANGE": {
        "args": ["key", "start", "stop"],
        "optional_args": ["WITHSCORES", "REV", "BYSCORE", "BYLEX", "LIMIT offset count"],
    },
    "ZCARD": {"args": ["key"], "optional_args": []},
    "ZSCORE": {"args": ["key", "member"], "optional_args": []},
    "ZRANK": {"args": ["key", "member"], "optional_args": []},
    "ZINCRBY": {"args": ["key", "increment", "member"], "optional_args": []},
    "ZCOUNT": {"args": ["key", "min", "max"], "optional_args": []},
    "ZSCAN": {"args": ["key", "cursor"], "optional_args": ["MATCH pattern", "COUNT count"]},
    # Blocking sorted set commands (historically crash-prone!)
    "BZPOPMIN": {"args": ["key", "timeout"], "optional_args": ["key ..."]},
    "BZPOPMAX": {"args": ["key", "timeout"], "optional_args": ["key ..."]},
    # Additional commands for Sorted Sets
    "ZDIFF": {"args": ["numkeys", "key"], "optional_args": ["key ...", "WITHSCORES"]},
    "ZDIFFSTORE": {"args": ["destination", "numkeys", "key"], "optional_args": ["key ..."]},
    "ZINTER": {
        "args": ["numkeys", "key"],
        "optional_args": ["key ...", "WEIGHTS", "weight", "AGGREGATE", "SUM|MIN|MAX", "WITHSCORES"],
    },
    "ZINTERCARD": {"args": ["numkeys", "key"], "optional_args": ["key ...", "LIMIT", "limit"]},
    "ZINTERSTORE": {
        "args": ["destination", "numkeys", "key"],
        "optional_args": ["key ...", "WEIGHTS", "weight", "AGGREGATE", "SUM|MIN|MAX"],
    },
    "ZLEXCOUNT": {"args": ["key", "min", "max"], "optional_args": []},
    "ZMPOP": {
        "args": ["numkeys", "key", "MIN|MAX"],
        "optional_args": ["key ...", "COUNT", "count"],
    },
    "BZMPOP": {
        "args": ["timeout", "numkeys", "key", "MIN|MAX"],
        "optional_args": ["key ...", "COUNT", "count"],
    },
    "ZMSCORE": {"args": ["key", "member"], "optional_args": ["member ..."]},
    "ZPOPMAX": {"args": ["key"], "optional_args": ["count"]},
    "ZPOPMIN": {"args": ["key"], "optional_args": ["count"]},
    "ZRANDMEMBER": {"args": ["key"], "optional_args": ["count", "WITHSCORES"]},
    "ZRANGEBYLEX": {"args": ["key", "min", "max"], "optional_args": ["LIMIT", "offset", "count"]},
    "ZRANGEBYSCORE": {
        "args": ["key", "min", "max"],
        "optional_args": ["WITHSCORES", "LIMIT", "offset", "count"],
    },
    "ZRANGESTORE": {
        "args": ["dst", "src", "min", "max"],
        "optional_args": ["BYSCORE", "BYLEX", "REV", "LIMIT", "offset", "count"],
    },
    "ZREVRANGE": {"args": ["key", "start", "stop"], "optional_args": ["WITHSCORES"]},
    "ZREVRANGEBYLEX": {
        "args": ["key", "max", "min"],
        "optional_args": ["LIMIT", "offset", "count"],
    },
    "ZREVRANGEBYSCORE": {
        "args": ["key", "max", "min"],
        "optional_args": ["WITHSCORES", "LIMIT", "offset", "count"],
    },
    "ZREVRANK": {"args": ["key", "member"], "optional_args": ["WITHSCORE"]},
    "ZREMRANGEBYLEX": {"args": ["key", "min", "max"], "optional_args": []},
    "ZREMRANGEBYRANK": {"args": ["key", "start", "stop"], "optional_args": []},
    "ZREMRANGEBYSCORE": {"args": ["key", "min", "max"], "optional_args": []},
    "ZUNION": {
        "args": ["numkeys", "key"],
        "optional_args": ["key ...", "WEIGHTS", "weight", "AGGREGATE", "SUM|MIN|MAX", "WITHSCORES"],
    },
    "ZUNIONSTORE": {
        "args": ["destination", "numkeys", "key"],
        "optional_args": ["key ...", "WEIGHTS", "weight", "AGGREGATE", "SUM|MIN|MAX"],
    },
    # Pub/Sub commands
    "PUBLISH": {"args": ["channel", "message"], "optional_args": []},
    "SUBSCRIBE": {"args": ["channel"], "optional_args": ["channel ..."]},
    "UNSUBSCRIBE": {"args": ["channel"], "optional_args": ["channel ..."]},
    "PSUBSCRIBE": {"args": ["pattern"], "optional_args": ["pattern ..."]},
    "PUNSUBSCRIBE": {"args": ["pattern"], "optional_args": ["pattern ..."]},
    "PUBSUB": {"args": ["subcommand"], "optional_args": ["argument ..."]},
    # Transaction commands
    "MULTI": {"args": [], "optional_args": []},
    "EXEC": {"args": [], "optional_args": []},
    "DISCARD": {"args": [], "optional_args": []},
    "WATCH": {"args": ["key"], "optional_args": ["key ..."]},
    "UNWATCH": {"args": [], "optional_args": []},
    # Scripting
    "EVAL": {"args": ["script", "numkeys", "key"], "optional_args": ["key ...", "arg", "arg ..."]},
    "EVALSHA": {"args": ["sha1", "numkeys", "key"], "optional_args": ["key ...", "arg", "arg ..."]},
    "SCRIPT": {"args": ["subcommand"], "optional_args": ["arg", "arg ..."]},
    # Connection
    "AUTH": {"args": ["password"], "optional_args": ["username"]},
    "SELECT": {"args": ["index"], "optional_args": []},
    "CLIENT": {"args": ["subcommand"], "optional_args": ["arg", "arg ..."]},
    "HELLO": {"args": [], "optional_args": ["protover", "AUTH username password", "SETNAME clientname"]},
    # Server
    "FLUSHDB": {"args": [], "optional_args": ["ASYNC", "SYNC"]},
    "FLUSHALL": {"args": [], "optional_args": ["ASYNC", "SYNC"]},
    "DBSIZE": {"args": [], "optional_args": []},
    "CONFIG": {"args": ["GET", "pattern"], "optional_args": []},
    "CONFIG SET": {"args": ["parameter", "value"], "optional_args": []},
    "CONFIG RESETSTAT": {"args": [], "optional_args": []},
    "MONITOR": {"args": [], "optional_args": []},
    "DEBUG": {"args": ["subcommand"], "optional_args": ["arg", "arg ..."]},
    "SLOWLOG": {"args": ["subcommand"], "optional_args": ["count"]},
    "MEMORY USAGE": {"args": ["key"], "optional_args": ["SAMPLES count"]},
    # Bitmap operations
    "BITCOUNT": {"args": ["key"], "optional_args": ["start", "end", "BYTE|BIT"]},
    "BITOP": {"args": ["operation", "destkey", "key"], "optional_args": ["key ..."]},
    "BITPOS": {"args": ["key", "bit"], "optional_args": ["start", "end", "BYTE|BIT"]},
    "BITFIELD": {
        "args": ["key"],
        "optional_args": [
            "GET bitfield_type bitfield_offset",
            "SET bitfield_type bitfield_offset value",
            "INCRBY bitfield_type bitfield_offset increment",
            "OVERFLOW WRAP|SAT|FAIL",
        ],
    },
    "BITFIELD_RO": {
        "args": ["key"],
        "optional_args": ["GET bitfield_type bitfield_offset"],
    },
    "GETBIT": {"args": ["key", "offset"], "optional_args": []},
    "SETBIT": {"args": ["key", "offset", "value"], "optional_args": []},
    # HyperLogLog
    "PFADD": {"args": ["key", "element"], "optional_args": ["element ..."]},
    "PFCOUNT": {"args": ["key"], "optional_args": ["key ..."]},
    "PFMERGE": {"args": ["destkey", "sourcekey"], "optional_args": ["sourcekey ..."]},
    # GEO commands
    "GEOADD": {
        "args": ["key", "longitude", "latitude", "member"],
        "optional_args": ["longitude latitude member ..."],
    },
    "GEODIST": {"args": ["key", "member1", "member2"], "optional_args": ["unit"]},
    "GEOHASH": {"args": ["key", "member"], "optional_args": ["member ..."]},
    "GEOPOS": {"args": ["key", "member"], "optional_args": ["member ..."]},
    "GEORADIUS": {
        "args": ["key", "longitude", "latitude", "radius", "unit"],
        "optional_args": [
            "WITHDIST",
            "WITHCOORD",
            "WITHHASH",
            "COUNT count",
            "ASC|DESC",
            "STORE key",
            "STOREDIST key",
        ],
    },
    "GEORADIUSBYMEMBER": {
        "args": ["key", "member", "radius", "unit"],
        "optional_args": [
            "WITHDIST",
            "WITHCOORD",
            "WITHHASH",
            "COUNT count",
            "ASC|DESC",
            "STORE key",
            "STOREDIST key",
        ],
    },
    # Streams
    "XADD": {
        "args": ["key", "ID", "field", "value"],
        "optional_args": ["field value ...", "MAXLEN|MINID count", "NOMKSTREAM"],
    },
    "XRANGE": {"args": ["key", "start", "end"], "optional_args": ["COUNT", "count"]},
    "XREVRANGE": {"args": ["key", "end", "start"], "optional_args": ["COUNT", "count"]},
    "XLEN": {"args": ["key"], "optional_args": []},
    "XREAD": {
        "args": ["STREAMS", "key", "id"],
        "optional_args": ["key id ...", "COUNT", "count", "BLOCK", "milliseconds"],
    },
    # Stream commands
    "XACK": {"args": ["key", "group", "ID"], "optional_args": ["ID ..."]},
    "XAUTOCLAIM": {
        "args": ["key", "group", "consumer", "min-idle-time", "start"],
        "optional_args": ["COUNT", "count", "JUSTID"],
    },
    "XCLAIM": {
        "args": ["key", "group", "consumer", "min-idle-time", "ID"],
        "optional_args": [
            "ID ...",
            "IDLE",
            "ms",
            "TIME",
            "ms-unix-time",
            "RETRYCOUNT",
            "count",
            "FORCE",
            "JUSTID",
        ],
    },
    "XDEL": {"args": ["key", "ID"], "optional_args": ["ID ..."]},
    "XGROUP CREATE": {"args": ["key", "groupname", "ID"], "optional_args": ["MKSTREAM"]},
    "XGROUP CREATECONSUMER": {"args": ["key", "groupname", "consumername"], "optional_args": []},
    "XGROUP DELCONSUMER": {"args": ["key", "groupname", "consumername"], "optional_args": []},
    "XGROUP DESTROY": {"args": ["key", "groupname"], "optional_args": []},
    "XGROUP SETID": {"args": ["key", "groupname", "ID"], "optional_args": []},
    "XINFO CONSUMERS": {"args": ["key", "groupname"], "optional_args": []},
    "XINFO GROUPS": {"args": ["key"], "optional_args": []},
    "XINFO STREAM": {"args": ["key"], "optional_args": ["FULL", "COUNT", "count"]},
    "XPENDING": {"args": ["key", "group"], "optional_args": ["start", "end", "count", "consumer"]},
    "XREADGROUP": {
        "args": ["GROUP", "group", "consumer", "STREAMS", "key", "ID"],
        "optional_args": ["key ID ...", "COUNT", "count", "BLOCK", "milliseconds", "NOACK"],
    },
    "XSETID": {"args": ["key", "last-id"], "optional_args": []},
    "XTRIM": {
        "args": ["key", "MAXLEN", "count"],
        "optional_args": ["MINID", "id", "LIMIT", "count", "APPROX", "EXACT"],
    },
    # DragonFly specific commands
    "DF.STATS": {"args": [], "optional_args": []},
    "DF.INFO": {"args": [], "optional_args": []},
    "MEMORY": {"args": ["USAGE", "key"], "optional_args": ["SAMPLES", "count"]},
    "CAS": {"args": ["key", "oldval", "newval"], "optional_args": []},
    # Dragonfly hash-specific commands
    "HEXPIRE": {"args": ["key", "seconds"], "optional_args": []},
    "HSETEX": {
        "args": ["key", "seconds", "field", "value"],
        "optional_args": ["field", "value ..."],
    },
    "SHRINK": {"args": [], "optional_args": []},
    # Dragonfly cluster commands
    "DFLYCLUSTER": {"args": ["subcommand"], "optional_args": ["arg", "arg ..."]},
    "DFLYCLUSTER MYID": {"args": [], "optional_args": []},
    "DFLYCLUSTER GETSLOTINFO": {"args": ["SLOTS", "slot"], "optional_args": ["slot ..."]},
    # Rate Limiter commands from Dragonfly
    "CL.THROTTLE": {
        "args": ["key", "max_burst", "count_per_period", "period"],
        "optional_args": ["quantity"],
    },
    # Search commands from Dragonfly
    "FT._LIST": {"args": [], "optional_args": []},
    "FT.CREATE": {
        "args": ["index", "SCHEMA"],
        "optional_args": [
            "ON",
            "HASH|JSON",
            "PREFIX",
            "count",
            "prefix",
            "prefix ...",
            "FILTER",
            "filter",
            "LANGUAGE",
            "default_lang",
            "LANGUAGE_FIELD",
            "lang_field",
            "SCORE",
            "default_score",
            "SCORE_FIELD",
            "score_field",
            "MAXTEXTFIELDS",
            "TEMPORARY",
            "seconds",
            "NOOFFSETS",
            "NOHL",
            "NOFIELDS",
            "NOFREQS",
            "STOPWORDS",
            "count",
            "stopword",
            "stopword ...",
        ],
    },
    "FT.DROPINDEX": {"args": ["index"], "optional_args": ["DD"]},
    "FT.INFO": {"args": ["index"], "optional_args": []},
    "FT.PROFILE": {
        "args": ["index", "SEARCH", "query"],
        "optional_args": ["NOCONTENT", "LIMIT", "offset", "num"],
    },
    "FT.SEARCH": {
        "args": ["index", "query"],
        "optional_args": [
            "NOCONTENT",
            "VERBATIM",
            "NOSTOPWORDS",
            "WITHSCORES",
            "WITHPAYLOADS",
            "WITHSORTKEYS",
            "FILTER",
            "numeric_field",
            "min",
            "max",
            "GEOFILTER",
            "geo_field",
            "lon",
            "lat",
            "radius",
            "m|km|mi|ft",
            "INKEYS",
            "count",
            "key",
            "key ...",
            "INFIELDS",
            "count",
            "field",
            "field ...",
            "RETURN",
            "count",
            "identifier",
            "AS",
            "property",
            "identifier",
            "AS",
            "property ...",
            "SUMMARIZE",
            "FIELDS",
            "count",
            "field",
            "field ...",
            "FRAGS",
            "num",
            "LEN",
            "fragsize",
            "SEPARATOR",
            "separator",
            "HIGHLIGHT",
            "FIELDS",
            "count",
            "field",
            "field ...",
            "TAGS",
            "open",
            "close",
            "SLOP",
            "slop",
            "TIMEOUT",
            "timeout",
            "INORDER",
            "LANGUAGE",
            "language",
            "EXPANDER",
            "expander",
            "SCORER",
            "scorer",
            "EXPLAINSCORE",
            "PAYLOAD",
            "payload",
            "SORTBY",
            "sort_field",
            "ASC|DESC",
            "LIMIT",
            "offset",
            "num",
        ],
    },
    "FT.ALTER": {"args": ["index", "SCHEMA ADD", "field_name", "field_type"], "optional_args": []},
    "FT.AGGREGATE": {
        "args": ["index", "query"],
        "optional_args": [
            "GROUPBY count field",
            "REDUCE function count arg",
            "SORTBY count field",
            "APPLY expression AS name",
            "LIMIT offset count",
            "FILTER expression",
        ],
    },
    "FT.CONFIG": {"args": ["GET|SET", "option"], "optional_args": ["value"]},
    "FT.TAGVALS": {"args": ["index", "field_name"], "optional_args": []},
    "FT.SYNDUMP": {"args": ["index"], "optional_args": []},
    "FT.SYNUPDATE": {
        "args": ["index", "synonym_group_id", "term", "term ..."],
        "optional_args": ["SKIPINITIALSCAN"],
    },
    # Bloom filter commands
    "BF.ADD": {"args": ["key", "item"], "optional_args": []},
    "BF.CARD": {"args": ["key"], "optional_args": []},
    "BF.EXISTS": {"args": ["key", "item"], "optional_args": []},
    "BF.INFO": {"args": ["key"], "optional_args": []},
    "BF.INSERT": {
        "args": ["key", "item"],
        "optional_args": [
            "CAPACITY",
            "capacity",
            "ERROR",
            "error",
            "EXPANSION",
            "expansion",
            "NOCREATE",
            "NONSCALING",
            "item ...",
        ],
    },
    "BF.LOADCHUNK": {"args": ["key", "iterator", "data"], "optional_args": []},
    "BF.MADD": {"args": ["key", "item"], "optional_args": ["item ..."]},
    "BF.MEXISTS": {"args": ["key", "item"], "optional_args": ["item ..."]},
    "BF.RESERVE": {
        "args": ["key", "error_rate", "capacity"],
        "optional_args": ["EXPANSION", "expansion", "NONSCALING"],
    },
    "BF.SCANDUMP": {"args": ["key", "iterator"], "optional_args": []},
    # Cuckoo filter commands
    "CF.ADD": {"args": ["key", "item"], "optional_args": []},
    "CF.ADDNX": {"args": ["key", "item"], "optional_args": []},
    "CF.COUNT": {"args": ["key", "item"], "optional_args": []},
    "CF.DEL": {"args": ["key", "item"], "optional_args": []},
    "CF.EXISTS": {"args": ["key", "item"], "optional_args": []},
    "CF.INFO": {"args": ["key"], "optional_args": []},
    "CF.INSERT": {
        "args": ["key", "item"],
        "optional_args": ["CAPACITY", "capacity", "NOCREATE", "item ..."],
    },
    "CF.INSERTNX": {
        "args": ["key", "item"],
        "optional_args": ["CAPACITY", "capacity", "NOCREATE", "item ..."],
    },
    "CF.LOADCHUNK": {"args": ["key", "iterator", "data"], "optional_args": []},
    "CF.MEXISTS": {"args": ["key", "item"], "optional_args": ["item ..."]},
    "CF.RESERVE": {
        "args": ["key", "capacity"],
        "optional_args": [
            "BUCKETSIZE",
            "bucketsize",
            "MAXITERATIONS",
            "maxiterations",
            "EXPANSION",
            "expansion",
        ],
    },
    "CF.SCANDUMP": {"args": ["key", "iterator"], "optional_args": []},
    # Count-Min Sketch commands
    "CMS.INCRBY": {"args": ["key", "item", "increment"], "optional_args": ["item increment ..."]},
    "CMS.INFO": {"args": ["key"], "optional_args": []},
    "CMS.INITBYDIM": {"args": ["key", "width", "depth"], "optional_args": []},
    "CMS.INITBYPROB": {"args": ["key", "error", "probability"], "optional_args": []},
    "CMS.MERGE": {
        "args": ["dest", "numkeys", "source"],
        "optional_args": ["source ...", "WEIGHTS", "weight", "weight ..."],
    },
    "CMS.QUERY": {"args": ["key", "item"], "optional_args": ["item ..."]},
    # JSON commands
    "JSON.ARRAPPEND": {"args": ["key", "path", "value"], "optional_args": ["value ..."]},
    "JSON.ARRINDEX": {"args": ["key", "path", "value"], "optional_args": ["start", "stop"]},
    "JSON.ARRINSERT": {"args": ["key", "path", "index", "value"], "optional_args": ["value ..."]},
    "JSON.ARRLEN": {"args": ["key"], "optional_args": ["path"]},
    "JSON.ARRPOP": {"args": ["key"], "optional_args": ["path", "index"]},
    "JSON.ARRTRIM": {"args": ["key", "path", "start", "stop"], "optional_args": []},
    "JSON.CLEAR": {"args": ["key"], "optional_args": ["path"]},
    "JSON.DEBUG": {"args": ["subcommand", "key"], "optional_args": ["path"]},
    "JSON.DEL": {"args": ["key"], "optional_args": ["path"]},
    "JSON.FORGET": {"args": ["key"], "optional_args": ["path"]},
    "JSON.GET": {
        "args": ["key"],
        "optional_args": [
            "INDENT",
            "indent",
            "NEWLINE",
            "newline",
            "SPACE",
            "space",
            "path",
            "path ...",
        ],
    },
    "JSON.MGET": {"args": ["key", "path"], "optional_args": ["key ..."]},
    "JSON.NUMINCRBY": {"args": ["key", "path", "number"], "optional_args": []},
    "JSON.NUMMULTBY": {"args": ["key", "path", "number"], "optional_args": []},
    "JSON.OBJKEYS": {"args": ["key"], "optional_args": ["path"]},
    "JSON.OBJLEN": {"args": ["key"], "optional_args": ["path"]},
    "JSON.RESP": {"args": ["key"], "optional_args": ["path"]},
    "JSON.SET": {"args": ["key", "path", "value"], "optional_args": ["NX|XX"]},
    "JSON.STRAPPEND": {"args": ["key"], "optional_args": ["path", "value"]},
    "JSON.STRLEN": {"args": ["key"], "optional_args": ["path"]},
    "JSON.TOGGLE": {"args": ["key", "path"], "optional_args": []},
    "JSON.TYPE": {"args": ["key"], "optional_args": ["path"]},
    "JSON.MERGE": {"args": ["key", "path", "json_value"], "optional_args": []},
    # Vector commands
    "VADD": {
        "args": ["key", "id", "vector"],
        "optional_args": ["id vector ...", "DIMENSIONS", "dimensions"],
    },
    "VADDONCE": {"args": ["key", "id", "vector"], "optional_args": ["DIMENSIONS", "dimensions"]},
    "VCREATE": {
        "args": ["key", "dimensions"],
        "optional_args": [
            "ALGORITHM",
            "algorithm",
            "M",
            "m",
            "EF_CONSTRUCTION",
            "ef_construction",
            "DISTANCE_METRIC",
            "distance_metric",
            "INITIAL_CAP",
            "initial_cap",
            "DATA_TYPE",
            "data_type",
        ],
    },
    "VDEL": {"args": ["key", "id"], "optional_args": ["id ..."]},
    "VDIM": {"args": ["key"], "optional_args": []},
    "VEXISTS": {"args": ["key", "id"], "optional_args": []},
    "VGET": {"args": ["key", "id"], "optional_args": []},
    "VGETALL": {"args": ["key"], "optional_args": []},
    "VGETATTR": {"args": ["key", "id"], "optional_args": []},
    "VINFO": {"args": ["key"], "optional_args": []},
    "VLINKS": {"args": ["key", "id"], "optional_args": []},
    "VRANDMEMBER": {"args": ["key"], "optional_args": ["count"]},
    "VREM": {"args": ["key", "id"], "optional_args": ["id ..."]},
    "VSETATTR": {"args": ["key", "id", "attributes"], "optional_args": []},
    "VSIM": {
        "args": ["key", "vector"],
        "optional_args": [
            "K",
            "k",
            "BYID",
            "id",
            "EFRUNTIME",
            "ef_runtime",
            "RADIUS",
            "radius",
            "RETURNED_ATTRIBUTES",
            "attributes",
            "RETURN_ATTRS",
        ],
    },
    # Server management commands
    "ASKING": {"args": [], "optional_args": []},
    "BGREWRITEAOF": {"args": [], "optional_args": []},
    "BGSAVE": {"args": [], "optional_args": ["SCHEDULE"]},
    "COMMAND": {
        "args": [],
        "optional_args": [
            "DOCS",
            "INFO",
            "command",
            "GETKEYS",
            "GETKEYSANDFLAGS",
            "COUNT",
            "LIST",
            "HELP",
        ],
    },
    "FAILOVER": {
        "args": [],
        "optional_args": ["TO", "host", "port", "ABORT", "TIMEOUT", "milliseconds", "FORCE"],
    },
    "LASTSAVE": {"args": [], "optional_args": []},
    "LOLWUT": {"args": [], "optional_args": ["VERSION", "version"]},
    "ROLE": {"args": [], "optional_args": []},
    "SAVE": {"args": [], "optional_args": []},
    "SHUTDOWN": {"args": [], "optional_args": ["NOSAVE", "SAVE", "NOW", "FORCE", "ABORT"]},
    "SLAVEOF": {"args": ["host", "port"], "optional_args": []},
    "REPLICAOF": {"args": ["host", "port"], "optional_args": []},
    "SWAPDB": {"args": ["index1", "index2"], "optional_args": []},
    "SYNC": {"args": [], "optional_args": []},
    "WAIT": {"args": ["numreplicas", "timeout"], "optional_args": []},
    "WAITAOF": {"args": ["numlocal", "numreplicas", "timeout"], "optional_args": []},
    "RESET": {"args": [], "optional_args": []},
    # Add commands from Valkey
    "COMMANDLOG": {"args": [], "optional_args": []},
    "COMMANDLOG GET": {"args": [], "optional_args": ["count"]},
    "COMMANDLOG HELP": {"args": [], "optional_args": []},
    "COMMANDLOG LEN": {"args": [], "optional_args": []},
    "COMMANDLOG RESET": {"args": [], "optional_args": []},
    "EVALSHA_RO": {
        "args": ["sha1", "numkeys", "key"],
        "optional_args": ["key ...", "arg", "arg ..."],
    },
    "EVAL_RO": {
        "args": ["script", "numkeys", "key"],
        "optional_args": ["key ...", "arg", "arg ..."],
    },
    "FCALL": {
        "args": ["function", "numkeys", "key"],
        "optional_args": ["key ...", "arg", "arg ..."],
    },
    "FCALL_RO": {
        "args": ["function", "numkeys", "key"],
        "optional_args": ["key ...", "arg", "arg ..."],
    },
    "FUNCTION": {"args": ["subcommand"], "optional_args": ["arg", "arg ..."]},
    "FUNCTION DELETE": {"args": ["library"], "optional_args": []},
    "FUNCTION DUMP": {"args": [], "optional_args": []},
    "FUNCTION FLUSH": {"args": [], "optional_args": ["ASYNC", "SYNC"]},
    "FUNCTION HELP": {"args": [], "optional_args": []},
    "FUNCTION KILL": {"args": [], "optional_args": []},
    "FUNCTION LIST": {"args": [], "optional_args": ["LIBRARYNAME", "pattern"]},
    "FUNCTION LOAD": {"args": ["code"], "optional_args": ["REPLACE"]},
    "FUNCTION RESTORE": {"args": ["payload"], "optional_args": ["FLUSH", "APPEND", "REPLACE"]},
    "FUNCTION STATS": {"args": [], "optional_args": []},
    "GEORADIUSBYMEMBER_RO": {
        "args": ["key", "member", "radius", "unit"],
        "optional_args": ["WITHDIST", "WITHCOORD", "WITHHASH", "COUNT", "count", "ASC|DESC"],
    },
    "GEORADIUS_RO": {
        "args": ["key", "longitude", "latitude", "radius", "unit"],
        "optional_args": ["WITHDIST", "WITHCOORD", "WITHHASH", "COUNT", "count", "ASC|DESC"],
    },
    "GEOSEARCH": {
        "args": [
            "key",
            "FROMLONLAT|FROMMEMBER",
            "longitude latitude|member",
            "BYRADIUS|BYBOX",
            "radius|width",
            "unit",
        ],
        "optional_args": ["WITHDIST", "WITHCOORD", "WITHHASH", "COUNT", "count", "ASC|DESC"],
    },
    "GEOSEARCHSTORE": {
        "args": [
            "destination",
            "source",
            "FROMLONLAT|FROMMEMBER",
            "longitude latitude|member",
            "BYRADIUS|BYBOX",
            "radius|width",
            "unit",
        ],
        "optional_args": [
            "WITHDIST",
            "WITHCOORD",
            "WITHHASH",
            "COUNT",
            "count",
            "ASC|DESC",
            "STOREDIST",
        ],
    },
    "JSON.MSET": {"args": ["key", "path", "value"], "optional_args": ["key path value ..."]},
    "LATENCY": {"args": ["subcommand"], "optional_args": ["arg", "arg ..."]},
    "LATENCY DOCTOR": {"args": [], "optional_args": []},
    "LATENCY GRAPH": {"args": ["event"], "optional_args": []},
    "LATENCY HELP": {"args": [], "optional_args": []},
    "LATENCY HISTOGRAM": {"args": ["event"], "optional_args": ["event ..."]},
    "LATENCY HISTORY": {"args": ["event"], "optional_args": []},
    "LATENCY LATEST": {"args": [], "optional_args": []},
    "LATENCY RESET": {"args": [], "optional_args": ["event", "event ..."]},
    "LCS": {
        "args": ["key1", "key2"],
        "optional_args": ["LEN", "IDX", "MINMATCHLEN", "len", "WITHMATCHLEN"],
    },
    "MEMORY DOCTOR": {"args": [], "optional_args": []},
    "MEMORY HELP": {"args": [], "optional_args": []},
    "MEMORY MALLOC-STATS": {"args": [], "optional_args": []},
    "MEMORY PURGE": {"args": [], "optional_args": []},
    "MEMORY STATS": {"args": [], "optional_args": []},
    "MODULE": {"args": ["subcommand"], "optional_args": ["arg", "arg ..."]},
    "MODULE HELP": {"args": [], "optional_args": []},
    "MODULE LIST": {"args": [], "optional_args": []},
    "MODULE LOAD": {"args": ["path"], "optional_args": ["arg", "arg ..."]},
    "MODULE LOADEX": {"args": ["path"], "optional_args": ["CONFIG", "name", "value"]},
    "MODULE UNLOAD": {"args": ["name"], "optional_args": []},
    "PFDEBUG": {"args": ["key"], "optional_args": []},
    "PFSELFTEST": {"args": [], "optional_args": []},
    "PUBSUB SHARDCHANNELS": {"args": [], "optional_args": ["pattern"]},
    "PUBSUB SHARDNUMSUB": {"args": [], "optional_args": ["shardchannel", "shardchannel ..."]},
    "REPLCONF": {"args": ["option", "value"], "optional_args": []},
    "RESTORE-ASKING": {
        "args": ["key", "ttl", "serialized-value"],
        "optional_args": ["REPLACE", "ABSTTL", "IDLETIME", "seconds", "FREQ", "frequency"],
    },
    "SCRIPT SHOW": {"args": [], "optional_args": []},
    "SORT_RO": {
        "args": ["key"],
        "optional_args": [
            "BY",
            "pattern",
            "LIMIT",
            "offset",
            "count",
            "GET",
            "pattern",
            "ASC|DESC",
            "ALPHA",
        ],
    },
    "SPUBLISH": {"args": ["shardchannel", "message"], "optional_args": []},
    "SSUBSCRIBE": {"args": ["shardchannel"], "optional_args": ["shardchannel ..."]},
    "SUNSUBSCRIBE": {"args": ["shardchannel"], "optional_args": ["shardchannel ..."]},
    # Add cluster commands from Valkey
    "CLUSTER": {"args": [], "optional_args": []},
    "CLUSTER ADDSLOTS": {"args": ["slot"], "optional_args": ["slot ..."]},
    "CLUSTER ADDSLOTSRANGE": {"args": ["start", "end"], "optional_args": ["start end ..."]},
    "CLUSTER BUMPEPOCH": {"args": [], "optional_args": []},
    "CLUSTER COUNT-FAILURE-REPORTS": {"args": ["node-id"], "optional_args": []},
    "CLUSTER COUNTKEYSINSLOT": {"args": ["slot"], "optional_args": []},
    "CLUSTER DELSLOTS": {"args": ["slot"], "optional_args": ["slot ..."]},
    "CLUSTER DELSLOTSRANGE": {"args": ["start", "end"], "optional_args": ["start end ..."]},
    "CLUSTER FAILOVER": {"args": [], "optional_args": ["FORCE", "TAKEOVER"]},
    "CLUSTER FLUSHSLOTS": {"args": [], "optional_args": []},
    "CLUSTER FORGET": {"args": ["node-id"], "optional_args": []},
    "CLUSTER GETKEYSINSLOT": {"args": ["slot", "count"], "optional_args": []},
    "CLUSTER HELP": {"args": [], "optional_args": []},
    "CLUSTER INFO": {"args": [], "optional_args": []},
    "CLUSTER KEYSLOT": {"args": ["key"], "optional_args": []},
    "CLUSTER LINKS": {"args": [], "optional_args": []},
    "CLUSTER MEET": {"args": ["ip", "port"], "optional_args": ["cluster-bus-port"]},
    "CLUSTER MYID": {"args": [], "optional_args": []},
    "CLUSTER MYSHARDID": {"args": [], "optional_args": []},
    "CLUSTER NODES": {"args": [], "optional_args": []},
    "CLUSTER REPLICAS": {"args": ["node-id"], "optional_args": []},
    "CLUSTER REPLICATE": {"args": ["node-id"], "optional_args": []},
    "CLUSTER RESET": {"args": [], "optional_args": ["HARD", "SOFT"]},
    "CLUSTER SAVECONFIG": {"args": [], "optional_args": []},
    "CLUSTER SET-CONFIG-EPOCH": {"args": ["epoch"], "optional_args": []},
    "CLUSTER SETSLOT": {"args": ["slot", "subcommand"], "optional_args": ["node-id"]},
    "CLUSTER SHARDS": {"args": [], "optional_args": []},
    "CLUSTER SLAVES": {"args": ["node-id"], "optional_args": []},
    "CLUSTER SLOT-STATS": {"args": [], "optional_args": []},
    "CLUSTER SLOTS": {"args": [], "optional_args": []},
    "READONLY": {"args": [], "optional_args": []},
    "READWRITE": {"args": [], "optional_args": []},
}

# Focus command logic
_RAW_FOCUS_COMMANDS_ENV = os.getenv("REDIS_FOCUS_COMMANDS", "").strip()
FOCUS_COMMANDS = []  # Will be empty list if commands are not set or invalid

if _RAW_FOCUS_COMMANDS_ENV:
    # Split by comma and clean up each command
    _potential_focus_commands = [
        cmd.strip().upper() for cmd in _RAW_FOCUS_COMMANDS_ENV.split(",") if cmd.strip()
    ]

    valid_commands = []
    invalid_commands = []

    for cmd in _potential_focus_commands:
        if cmd in REDIS_COMMANDS:
            valid_commands.append(cmd)
        else:
            invalid_commands.append(cmd)

    if valid_commands:
        FOCUS_COMMANDS = valid_commands
        if len(valid_commands) == 1:
            print(
                f"Info: Focus command enabled: '{valid_commands[0]}' (from environment variable REDIS_FOCUS_COMMANDS='{_RAW_FOCUS_COMMANDS_ENV}')"
            )
        else:
            print(
                f"Info: Focus commands enabled: {valid_commands} (from environment variable REDIS_FOCUS_COMMANDS='{_RAW_FOCUS_COMMANDS_ENV}')"
            )

    if invalid_commands:
        print(
            f"Warning: Invalid commands '{invalid_commands}' from environment variable REDIS_FOCUS_COMMANDS are not valid command keys in REDIS_COMMANDS and will be ignored."
        )

    if not valid_commands:
        print(
            f"Warning: No valid commands found in environment variable REDIS_FOCUS_COMMANDS='{_RAW_FOCUS_COMMANDS_ENV}'. Focus commands will be disabled."
        )
else:
    print(
        "Info: Environment variable REDIS_FOCUS_COMMANDS is not set or empty. Focus commands will be disabled."
    )

# Excluded commands logic
_DEFAULT_EXCLUDED_COMMANDS = ["SHUTDOWN", "FLUSHDB", "FLUSHALL"]
_RAW_EXCLUDE_COMMANDS_ENV = os.getenv("REDIS_EXCLUDE_COMMANDS", "").strip()

if _RAW_EXCLUDE_COMMANDS_ENV:
    # If environment variable is provided, use it to define excluded commands
    EXCLUDED_COMMANDS = [cmd.strip().upper() for cmd in _RAW_EXCLUDE_COMMANDS_ENV.split(",") if cmd.strip()]
else:
    # Fallback to default list
    EXCLUDED_COMMANDS = _DEFAULT_EXCLUDED_COMMANDS.copy()

# Validate excluded commands and issue warnings for unknown ones
_invalid_excludes = [cmd for cmd in EXCLUDED_COMMANDS if cmd not in REDIS_COMMANDS]
if _invalid_excludes:
    print(
        f"Warning: Invalid commands in REDIS_EXCLUDE_COMMANDS will be ignored: {_invalid_excludes}"
    )
    EXCLUDED_COMMANDS = [cmd for cmd in EXCLUDED_COMMANDS if cmd in REDIS_COMMANDS]

if EXCLUDED_COMMANDS:
    print(f"Info: The following commands will be excluded from fuzzing: {EXCLUDED_COMMANDS}")
else:
    print("Info: No commands are excluded from fuzzing.")

# ============================================================================
# KEY POOL: Fixed set of keys for realistic cross-command interactions
# ============================================================================
# Using a small pool of reusable keys means commands will actually operate
# on existing data (GET finds values SET created, RENAME operates on real keys, etc.)
KEY_POOL_STRINGS = [f"fz:str:{i}" for i in range(10)]
KEY_POOL_LISTS = [f"fz:list:{i}" for i in range(8)]
KEY_POOL_HASHES = [f"fz:hash:{i}" for i in range(8)]
KEY_POOL_SETS = [f"fz:set:{i}" for i in range(8)]
KEY_POOL_ZSETS = [f"fz:zset:{i}" for i in range(8)]
KEY_POOL_STREAMS = [f"fz:stream:{i}" for i in range(5)]
KEY_POOL_JSON = [f"fz:json:{i}" for i in range(5)]
KEY_POOL_GEO = [f"fz:geo:{i}" for i in range(4)]
KEY_POOL_BF = [f"fz:bf:{i}" for i in range(3)]
KEY_POOL_VECTORS = [f"fz:vec:{i}" for i in range(3)]
KEY_POOL_ALL = (
    KEY_POOL_STRINGS + KEY_POOL_LISTS + KEY_POOL_HASHES + KEY_POOL_SETS
    + KEY_POOL_ZSETS + KEY_POOL_STREAMS + KEY_POOL_JSON + KEY_POOL_GEO
    + KEY_POOL_BF + KEY_POOL_VECTORS
)
# Probability of using a pool key vs generating a random one
KEY_POOL_RATIO = float(os.getenv("KEY_POOL_RATIO", "0.7"))

FIELD_POOL = [f"field:{i}" for i in range(15)]
MEMBER_POOL = [f"member:{i}" for i in range(15)]
GROUP_POOL = [f"group:{i}" for i in range(5)]
CONSUMER_POOL = [f"consumer:{i}" for i in range(5)]
INDEX_POOL = [f"idx:{i}" for i in range(3)]


def pool_key(pool=None):
    """Return a key from pool with KEY_POOL_RATIO probability, else random."""
    if pool is None:
        pool = KEY_POOL_ALL
    if random.random() < KEY_POOL_RATIO:
        return random.choice(pool)
    return "key:" + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(1, 10))
    )


def pool_field():
    if random.random() < KEY_POOL_RATIO:
        return random.choice(FIELD_POOL)
    return "field:" + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(1, 10))
    )


def pool_member():
    if random.random() < KEY_POOL_RATIO:
        return random.choice(MEMBER_POOL)
    return "member:" + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(1, 10))
    )


# ============================================================================
# EDGE-CASE VALUES: Boundary values that historically trigger crashes
# ============================================================================
EDGE_CASE_INTEGERS = [
    "0", "-1", "1",
    "2147483647", "-2147483648",  # int32 boundaries
    "2147483648", "-2147483649",  # int32 overflow
    "9223372036854775807", "-9223372036854775808",  # int64 boundaries
    "9223372036854775808", "-9223372036854775809",  # int64 overflow
    "99999999999999999999999",  # huge number
    "0x7FFFFFFF",  # hex format
]

EDGE_CASE_FLOATS = [
    "0.0", "-0.0", "1.0", "-1.0",
    "inf", "-inf", "+inf",
    "nan", "NaN",
    "1e308", "-1e308", "1e-308",
    "1.7976931348623157e+308",  # DBL_MAX
    "2.2250738585072014e-308",  # DBL_MIN
    "0.1", "0.2", "0.3",  # floating point precision
]

EDGE_CASE_SCORES = [
    "+inf", "-inf", "inf",
    "0", "-0",
    "nan",
    "9223372036854775807",
    "-9223372036854775808",
    "(1", "(5",  # exclusive ranges
    "-inf", "+inf",
    "1e100", "-1e100",
]

EDGE_CASE_STRINGS = [
    "",  # empty string
    "\x00",  # null byte
    "\x00\x00\x00",  # multiple null bytes
    "A" * 1024,  # 1KB string
    "B" * 65536,  # 64KB string
    "C" * 131072,  # 128KB string
    "\r\n\r\n",  # RESP-like delimiters
    "*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n",  # embedded RESP
    "\xff\xfe\xfd\xfc",  # high bytes
    "\\",  # single backslash
    "\"" * 100,  # many quotes
]

EDGE_CASE_STREAM_IDS = [
    "*",  # auto-generate
    "0-0",  # minimum
    "$",  # last entry
    ">",  # new entries (for XREADGROUP)
    "0",
    "18446744073709551615-18446744073709551615",  # max uint64
    "9999999999999-9999999999999",
    "0-1", "1-0", "1-1",
]

BITFIELD_TYPES = [
    "u1", "u8", "u16", "u32", "u64",
    "i1", "i8", "i16", "i32", "i64",
    "u0", "i0",  # edge case - zero width
    "u63", "i63",
    "u7", "i7",
]

BITFIELD_OFFSETS = [
    "0", "1", "7", "8", "15", "16", "31", "32", "63", "64",
    "#0", "#1", "#2", "#3",  # bitfield offset with # prefix
    "100", "1000", "65535",
]


def _deep_json(depth=60):
    """Generate deeply nested JSON that can trigger stack overflow."""
    s = '{"a":' * depth + '"val"' + '}' * depth
    return s


def _wide_json(width=50):
    """Generate wide JSON object."""
    fields = ",".join(f'"f{i}":{i}' for i in range(width))
    return "{" + fields + "}"


def _nested_array_json(depth=40):
    """Generate deeply nested JSON arrays."""
    return "[" * depth + "1" + "]" * depth


EDGE_CASE_JSON = [
    '{"key":"value"}',
    '{"nested":{"deep":{"deeper":{"deepest":"value"}}}}',
    '[]',
    '{}',
    'null',
    'true',
    'false',
    '""',
    '0',
    '-1',
    '1.5e10',
    '[1,2,3,4,5]',
    '{"arr":[1,"two",true,null,3.14]}',
    _deep_json(64),
    _wide_json(100),
    _nested_array_json(50),
    '{"special":"value\\nwith\\ttabs\\r\\nand\\\\slashes"}',
    '{"unicode":"\\u0000\\u001f\\uffff"}',
    '{"big_num":99999999999999999999999999999999}',
    '{"empty_nested":{"a":{"b":{"c":{}}}}}',
]

EDGE_CASE_JSONPATH = [
    "$",
    "$.",
    "$..",
    "$..field",
    "$[0]",
    "$[-1]",
    "$[0:10]",
    "$[*]",
    "$.*.field",
    "$..['field']",
    "$.field[?(@.value>10)]",
    "$.arr[0,1,2]",
    "$.arr[-1:]",
    "$['key with spaces']",
    "$['key.with.dots']",
]

# Config parameters that can be SET at runtime (for CONFIG SET fuzzing)
CONFIG_PARAMS = [
    ("maxmemory", lambda: random.choice(["0", "100mb", "1gb", "10gb", "100"])),
    ("hz", lambda: str(random.randint(1, 500))),
    ("databases", lambda: str(random.randint(1, 1024))),
    ("maxclients", lambda: str(random.randint(1, 100000))),
    ("tcp-backlog", lambda: str(random.randint(1, 65535))),
    ("timeout", lambda: str(random.randint(0, 3600))),
    ("tcp-keepalive", lambda: str(random.randint(0, 3600))),
    ("list-max-listpack-size", lambda: str(random.randint(-5, 100))),
    ("set-max-intset-entries", lambda: str(random.randint(0, 10000))),
    ("zset-max-listpack-entries", lambda: str(random.randint(0, 10000))),
    ("hash-max-listpack-entries", lambda: str(random.randint(0, 10000))),
]

# Lua scripts with various complexity levels for EVAL fuzzing
# Organized by attack surface / crash category
EDGE_CASE_SCRIPTS = [
    # ===== BASIC =====
    "return 1",
    "return 'hello'",
    "return {KEYS[1],ARGV[1]}",
    "return redis.call('SET',KEYS[1],ARGV[1])",
    "return redis.call('GET',KEYS[1])",

    # ===== MULTI-COMMAND CHAINS (state transitions across shards) =====
    "redis.call('SET',KEYS[1],'a'); return redis.call('GET',KEYS[1])",
    "redis.call('SET','lua:k1','v1'); redis.call('SET','lua:k2','v2'); return redis.call('MGET','lua:k1','lua:k2')",
    # Chain many commands in single script
    "for i=1,20 do redis.call('SET','lua:chain:'..i,i) end; local r={}; for i=1,20 do r[i]=redis.call('GET','lua:chain:'..i) end; return r",
    # Mix data structure types in one script
    "redis.call('SET',KEYS[1],'str'); redis.call('LPUSH','lua:list','a','b'); redis.call('SADD','lua:set','x','y'); redis.call('ZADD','lua:zset',1,'m'); return {redis.call('GET',KEYS[1]),redis.call('LRANGE','lua:list',0,-1),redis.call('SMEMBERS','lua:set')}",
    # Overwrite key with different type
    "redis.call('SET',KEYS[1],'string_val'); redis.call('DEL',KEYS[1]); redis.call('LPUSH',KEYS[1],'list_elem'); return redis.call('TYPE',KEYS[1])",

    # ===== ERROR HANDLING (pcall, error propagation) =====
    "local ok,err = pcall(redis.call,'INVALID'); return err",
    "local ok,err = pcall(redis.call,'SET'); return tostring(err)",
    # pcall chain
    "local ok1,r1 = pcall(redis.call,'SET',KEYS[1],'v'); local ok2,r2 = pcall(redis.call,'INCR',KEYS[1]); return {ok1,ok2,tostring(r2)}",
    # error_reply and status_reply
    "return redis.error_reply('custom error message')",
    "return redis.status_reply('custom status')",
    # pcall with wrong argument count
    "local ok,err = pcall(redis.call,'SET','only_key'); return {ok, tostring(err)}",
    # Error after partial success
    "redis.call('SET',KEYS[1],'good'); local ok,err = pcall(redis.call,'LPUSH',KEYS[1],'fail_on_string'); return {redis.call('GET',KEYS[1]), ok, tostring(err)}",

    # ===== TYPE CONFUSION (operate on wrong types) =====
    "redis.call('SET',KEYS[1],'notanumber'); return redis.call('INCR',KEYS[1])",
    "redis.call('SET',KEYS[1],'hello'); local ok,e = pcall(redis.call,'LPUSH',KEYS[1],'x'); return {ok,tostring(e)}",
    "redis.call('LPUSH',KEYS[1],'elem'); local ok,e = pcall(redis.call,'INCR',KEYS[1]); return {ok,tostring(e)}",
    "redis.call('SADD',KEYS[1],'m1'); local ok,e = pcall(redis.call,'GET',KEYS[1]); return {ok,tostring(e)}",

    # ===== LARGE RETURN VALUES (stack depth / memory pressure) =====
    "local t = {}; for i=1,100 do t[i] = 'item'..i end; return t",
    "local t = {}; for i=1,1000 do t[i] = string.rep('x',100) end; return t",
    # Deeply nested tables (approach 128-level limit)
    "local t = {val='leaf'}; for i=1,120 do t = {nested=t} end; return t",
    # Wide + deep
    "local t = {}; for i=1,50 do t[i] = {}; for j=1,50 do t[i][j] = i*100+j end end; return t",

    # ===== LOOPS (CPU pressure, timeout edge cases) =====
    "local x = 0; for i=1,1000 do x = x + 1 end; return x",
    "local x = 0; for i=1,100000 do x = x + i end; return x",
    # String building loop (memory pressure)
    "local s = ''; for i=1,1000 do s = s .. 'x' end; return s",
    "local s = ''; for i=1,10000 do s = s .. string.char(math.random(65,90)) end; return #s",

    # ===== CJSON LIBRARY (JSON encode/decode edge cases) =====
    "return cjson.encode({key='value',num=42,arr={1,2,3}})",
    "return cjson.encode(cjson.decode('{\"a\":1,\"b\":[1,2,3],\"c\":null}'))",
    # Deep JSON nesting via cjson
    "local s = '{'; for i=1,60 do s = s..'\"a\":{' end; s = s..'\"v\":1'; for i=1,60 do s = s..'}' end; s = s..'}'; local ok,r = pcall(cjson.decode,s); return {ok,tostring(r)}",
    # Invalid JSON
    "local ok,err = pcall(cjson.decode,'{invalid}'); return {ok,tostring(err)}",
    "local ok,err = pcall(cjson.decode,''); return {ok,tostring(err)}",
    "local ok,err = pcall(cjson.decode,string.rep('{',200)); return {ok,tostring(err)}",
    # Encode special values
    "local ok,err = pcall(cjson.encode,{val=1/0}); return {ok,tostring(err)}",
    "local ok,err = pcall(cjson.encode,{val=0/0}); return {ok,tostring(err)}",
    # Round-trip stress
    "local d = cjson.decode('{\"nums\":[1,1.5,1e10,-1e-10,0]}'); d.nums[6] = 9999999999999999; return cjson.encode(d)",

    # ===== CMSGPACK LIBRARY =====
    "return cmsgpack.pack({1,2,3,'hello',true,false})",
    "local packed = cmsgpack.pack({key='val',n=42}); return cmsgpack.unpack(packed)",
    # Pack large data
    "local t = {}; for i=1,500 do t[i] = string.rep('a',i) end; local p = cmsgpack.pack(t); return #p",
    # Unpack invalid data
    "local ok,err = pcall(cmsgpack.unpack,'\\xff\\xfe\\xfd'); return {ok,tostring(err)}",
    "local ok,err = pcall(cmsgpack.unpack,''); return {ok,tostring(err)}",

    # ===== STRUCT LIBRARY (binary packing) =====
    "return struct.pack('I4',4294967295)",
    "return struct.pack('i4',-2147483648)",
    "return {struct.unpack('I4I4',struct.pack('I4I4',12345,67890))}",
    # Pack/unpack edge cases
    "return struct.pack('I8',0)",
    "local ok,err = pcall(struct.pack,'I4',-1); return {ok,tostring(err)}",
    "local ok,err = pcall(struct.unpack,'I4','ab'); return {ok,tostring(err)}",

    # ===== BIT LIBRARY =====
    "return bit.bor(0xFF,0xFF00)",
    "return bit.band(0xFFFF,0x0F0F)",
    "return bit.tohex(bit.bxor(0xDEAD,0xBEEF))",
    "return bit.lshift(1,31)",
    "return bit.rshift(-1,1)",
    "return bit.tobit(2^40 + 123)",

    # ===== SHA1 HASH =====
    "return redis.sha1hex('hello world')",
    "return redis.sha1hex('')",
    "return redis.sha1hex(string.rep('A',1000000))",

    # ===== REDIS.CALL WITH COMPLEX COMMANDS =====
    "return redis.call('HGETALL',KEYS[1])",
    # HSET + HGETALL in loop
    "for i=1,20 do redis.call('HSET',KEYS[1],'field'..i,'value'..i) end; return redis.call('HGETALL',KEYS[1])",
    # Sorted set operations
    "for i=1,10 do redis.call('ZADD',KEYS[1],math.random()*100,'member'..i) end; return redis.call('ZRANGEBYSCORE',KEYS[1],'-inf','+inf','WITHSCORES')",
    # Stream operations from Lua
    "redis.call('XADD',KEYS[1],'*','f1','v1'); redis.call('XADD',KEYS[1],'*','f2','v2'); return redis.call('XRANGE',KEYS[1],'-','+')",
    # JSON from Lua
    "redis.call('JSON.SET',KEYS[1],'$',cjson.encode({name='test',arr={1,2,3}})); return redis.call('JSON.GET',KEYS[1],'$')",
    # BITFIELD from Lua
    "return redis.call('BITFIELD',KEYS[1],'SET','u8','0','255','GET','u8','0')",
    "return redis.call('BITFIELD',KEYS[1],'SET','u64','0','18446744073709551615')",
    # RENAME from Lua (cross-key)
    "redis.call('SET',KEYS[1],'rename_src'); redis.call('SET',KEYS[2],'rename_dst'); redis.call('RENAME',KEYS[1],KEYS[2]); return redis.call('GET',KEYS[2])",
    # SORT from Lua
    "redis.call('LPUSH',KEYS[1],'3','1','4','1','5'); return redis.call('SORT',KEYS[1],'ASC')",
    # COPY from Lua
    "redis.call('SET',KEYS[1],'copy_val'); redis.call('COPY',KEYS[1],KEYS[2],'REPLACE'); return redis.call('GET',KEYS[2])",

    # ===== DRAGONFLY-SPECIFIC FUNCTIONS =====
    # dragonfly.ihash
    "local ok,r = pcall(dragonfly.ihash,0,KEYS[1],false); return {ok,tostring(r)}",
    # dragonfly.randstr
    "local ok,r = pcall(dragonfly.randstr,16); return {ok,tostring(r)}",
    "local ok,r = pcall(dragonfly.randstr,5,8); return {ok,tostring(r)}",

    # ===== KEYS/ARGV EDGE CASES =====
    # Access non-existent KEYS/ARGV indices
    "return KEYS[999]",
    "return ARGV[999]",
    # Empty KEYS
    "return #KEYS",
    # Use KEYS as table
    "local k = KEYS; return #k",
    # Modify KEYS (should this be allowed?)
    "KEYS[1] = 'overwritten'; return KEYS[1]",

    # ===== STRING OPERATIONS (memory edge cases) =====
    # Large string construction
    "return string.rep('A',65536)",
    "return string.rep('\\0',1024)",
    # String format edge cases
    "return string.format('%d',2^53)",
    "return string.format('%.20f',1/3)",
    # Pattern matching
    "return string.find(string.rep('a',10000),'aaa')",
    "return string.gsub(string.rep('abc',1000),'b','B')",

    # ===== MATH EDGE CASES =====
    "return math.huge",
    "return -math.huge",
    "return tostring(0/0)",
    "return math.maxinteger or 2^53",
    "return 2^53 + 1",
    "return 2^63",

    # ===== TABLE MANIPULATION EDGE CASES =====
    # Lua 5.1 compat functions
    "local t = {1,2,3}; return table.getn(t)",
    "local t = {}; table.foreach({a=1,b=2}, function(k,v) t[#t+1]=k..':'..v end); return t",
    # unpack large table
    "local t = {}; for i=1,200 do t[i]=i end; return unpack(t)",

    # ===== SCRIPT FLAGS (Dragonfly-specific) =====
    # These scripts have special Dragonfly flags embedded
    "--!df flags=allow-undeclared-keys\nredis.call('SET','undeclared:key1','value1'); return redis.call('GET','undeclared:key1')",
    "--!df flags=disable-atomicity\nfor i=1,10 do redis.call('SET','noatomic:'..i,i) end; return 'done'",

    # ===== MULTI-KEY OPERATIONS (shard interaction) =====
    # Operations that touch many different keys
    "for i=1,10 do redis.call('SET',KEYS[1]..':'..i,i) end; local r={}; for i=1,10 do r[i]=redis.call('GET',KEYS[1]..':'..i) end; return r",
    # DEL multiple keys
    "for i=1,5 do redis.call('SET','lua:del:'..i,'v') end; return redis.call('DEL','lua:del:1','lua:del:2','lua:del:3','lua:del:4','lua:del:5')",
]

# Search field type specifications for FT.CREATE
SEARCH_FIELD_TYPES = ["TEXT", "TAG", "NUMERIC", "GEO", "VECTOR"]
SEARCH_FIELD_OPTIONS = {
    "TEXT": ["SORTABLE", "NOINDEX", "NOSTEM", "WEIGHT 1.0", "PHONETIC dm:en"],
    "TAG": ["SORTABLE", "NOINDEX", "SEPARATOR ,", "CASESENSITIVE", "WITHSUFFIXTRIE"],
    "NUMERIC": ["SORTABLE", "NOINDEX"],
    "GEO": ["SORTABLE", "NOINDEX"],
    "VECTOR": ["ALGORITHM HNSW", "ALGORITHM FLAT"],
}


# Data types for random value generation
DATA_TYPES = {
    "string": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(1, 20))
    ),
    "integer": lambda: random.choice(EDGE_CASE_INTEGERS) if random.random() < 0.3
        else str(random.randint(-1000000, 1000000)),
    "float": lambda: random.choice(EDGE_CASE_FLOATS) if random.random() < 0.3
        else str(random.uniform(-1000000, 1000000)),
    "key": lambda: pool_key(),
    "field": lambda: pool_field(),
    "member": lambda: pool_member(),
    "channel": lambda: "channel:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(1, 10))
    ),
    "pattern": lambda: "*:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789*?[]")
        for _ in range(random.randint(1, 10))
    ),
    "score": lambda: random.choice(EDGE_CASE_SCORES) if random.random() < 0.3
        else str(random.uniform(-1000, 1000)),
    "index": lambda: str(random.randint(-100, 100)),
    "count": lambda: str(random.randint(1, 100)),
    "cursor": lambda: str(random.randint(0, 10000)),
    "increment": lambda: str(random.randint(-100, 100)),
    "decrement": lambda: str(random.randint(-100, 100)),
    "seconds": lambda: str(random.randint(1, 3600)),
    "milliseconds": lambda: str(random.randint(1, 3600000)),
    "offset": lambda: str(random.randint(0, 100)),
    "start": lambda: str(random.randint(-100, 100)),
    "end": lambda: str(random.randint(-100, 100)),
    "stop": lambda: str(random.randint(-100, 100)),
    "min": lambda: str(random.randint(-1000, 1000)),
    "max": lambda: str(random.randint(-1000, 1000)),
    "subcommand": lambda: random.choice(["CHANNELS", "NUMPAT", "NUMSUB"]),
    "section": lambda: random.choice(
        [
            "SERVER",
            "CLIENTS",
            "MEMORY",
            "PERSISTENCE",
            "STATS",
            "REPLICATION",
            "CPU",
            "COMMANDSTATS",
            "CLUSTER",
            "KEYSPACE",
        ]
    ),
    "message": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(1, 50))
    ),
    "value": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(1, 50))
    ),
    "element": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(1, 50))
    ),
    "script": lambda: random.choice(EDGE_CASE_SCRIPTS),
    "numkeys": lambda: str(random.randint(0, 3)),
    "sha1": lambda: "".join(random.choice("0123456789abcdef") for _ in range(40)),
    "password": lambda: "".join(
        random.choice(string.ascii_letters + string.digits) for _ in range(random.randint(4, 12))
    ),
    "username": lambda: "".join(
        random.choice(string.ascii_letters) for _ in range(random.randint(3, 8))
    ),
    "longitude": lambda: str(random.uniform(-180, 180)),
    "latitude": lambda: str(random.uniform(-90, 90)),
    "radius": lambda: str(random.uniform(0, 100)),
    "unit": lambda: random.choice(["m", "km", "ft", "mi"]),
    "ID": lambda: random.choice(EDGE_CASE_STREAM_IDS) if random.random() < 0.3
        else f"{random.randint(0, 1000)}-{random.randint(0, 1000)}",
    "operation": lambda: random.choice(["AND", "OR", "XOR", "NOT"]),
    "destkey": lambda: "key",
    "sourcekey": lambda: "key",
    "arg": lambda: "string",
    "bit": lambda: random.choice(["0", "1"]),
    # New data types
    "categoryname": lambda: random.choice(
        [
            "string",
            "list",
            "set",
            "sorted_set",
            "hash",
            "pubsub",
            "transaction",
            "connection",
            "server",
            "scripting",
        ]
    ),
    "command": lambda: random.choice(list(REDIS_COMMANDS.keys())),
    "bits": lambda: str(random.randint(1, 256)),
    "rule": lambda: random.choice(
        [
            "on",
            "off",
            "nopass",
            "+@all",
            "-@all",
            "+@string",
            "-@dangerous",
            ">password",
            "<password",
        ]
    ),
    "groupname": lambda: random.choice(GROUP_POOL) if random.random() < KEY_POOL_RATIO
        else "group:" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8))),
    "consumername": lambda: random.choice(CONSUMER_POOL) if random.random() < KEY_POOL_RATIO
        else "consumer:" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8))),
    "min-idle-time": lambda: str(random.randint(1, 10000)),
    "ms-unix-time": lambda: str(random.randint(1000000000, 2000000000)),
    "last-id": lambda: f"{random.randint(0, 1000)}-{random.randint(0, 1000)}",
    "weight": lambda: str(random.uniform(0.1, 10.0)),
    "limit": lambda: str(random.randint(1, 100)),
    "destination": lambda: pool_key(),
    "dst": lambda: pool_key(),
    "src": lambda: pool_key(),
    "source": lambda: pool_key(),
    "newkey": lambda: pool_key(),
    "item": lambda: "item:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(1, 10))
    ),
    "error_rate": lambda: str(random.uniform(0.001, 0.1)),
    "capacity": lambda: str(random.randint(100, 10000)),
    "expansion": lambda: str(random.randint(1, 5)),
    "iterator": lambda: str(random.randint(0, 100)),
    "data": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(10, 50))
    ),
    "bucketsize": lambda: str(random.randint(1, 10)),
    "maxiterations": lambda: str(random.randint(10, 100)),
    "error": lambda: str(random.uniform(0.01, 0.1)),
    "probability": lambda: str(random.uniform(0.01, 0.1)),
    "width": lambda: str(random.randint(10, 100)),
    "depth": lambda: str(random.randint(5, 20)),
    "path": lambda: random.choice(["$", "$[0]", "$.field", "$.nested.field", "$..field"]),
    "indent": lambda: str(random.randint(0, 4)),
    "newline": lambda: random.choice(["\\n", "\\r\\n"]),
    "space": lambda: " ",
    "number": lambda: str(random.uniform(-100, 100)),
    "id": lambda: "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(3, 8))
    ),
    "vector": lambda: "["
    + ",".join(str(random.uniform(-1, 1)) for _ in range(random.randint(2, 10)))
    + "]",
    "dimensions": lambda: str(random.randint(2, 128)),
    "algorithm": lambda: random.choice(["FLAT", "HNSW"]),
    "m": lambda: str(random.randint(5, 50)),
    "ef_construction": lambda: str(random.randint(10, 500)),
    "distance_metric": lambda: random.choice(["L2", "IP", "COSINE"]),
    "initial_cap": lambda: str(random.randint(1000, 10000)),
    "data_type": lambda: random.choice(["FLOAT32", "FLOAT64"]),
    "ef_runtime": lambda: str(random.randint(10, 1000)),
    "attributes": lambda: '{"'
    + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8)))
    + '":"'
    + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8)))
    + '"}',
    "host": lambda: random.choice(["localhost", "127.0.0.1", "redis-server"]),
    "port": lambda: str(random.randint(1024, 65535)),
    "numreplicas": lambda: str(random.randint(0, 5)),
    "numlocal": lambda: str(random.randint(0, 5)),
    "index1": lambda: str(random.randint(0, 15)),
    "index2": lambda: str(random.randint(0, 15)),
    "timeout": lambda: str(random.randint(100, 10000)),
    "group": lambda: "group:"
    + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8))),
    # New data types
    "slot": lambda: str(random.randint(0, 16383)),
    "node-id": lambda: "".join(random.choice("0123456789abcdef") for _ in range(40)),
    "epoch": lambda: str(random.randint(1, 10000)),
    "subcommand": lambda: random.choice(["IMPORTING", "MIGRATING", "NODE", "STABLE"]),
    "cluster-bus-port": lambda: str(random.randint(10000, 30000)),
    "event": lambda: random.choice(
        [
            "command",
            "fast-command",
            "fork",
            "aof-fsync-always",
            "aof-write",
            "expire-cycle",
            "eviction",
        ]
    ),
    "library": lambda: "lib:"
    + "".join(random.choice(string.ascii_lowercase) for _ in range(random.randint(3, 10))),
    "function": lambda: "myfunc",
    "code": lambda: "redis.register_function('myfunc', function() return 'hello' end)",
    "payload": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        for _ in range(random.randint(20, 100))
    ),
    "shardchannel": lambda: "shard:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(3, 8))
    ),
    "option": lambda: random.choice(["ACK", "GETACK", "CAPA", "LISTENING-PORT"]),
    "key1": lambda: "key1:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(1, 10))
    ),
    "key2": lambda: "key2:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(1, 10))
    ),
    "len": lambda: str(random.randint(1, 10)),
    "path": lambda: random.choice(["/path/to/module.so", "./module.so"]),
    "name": lambda: "".join(
        random.choice(string.ascii_lowercase) for _ in range(random.randint(3, 10))
    ),
    "ip": lambda: ".".join(str(random.randint(0, 255)) for _ in range(4)),
    "frequency": lambda: str(random.randint(1, 100)),
    "serialized-value": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        for _ in range(random.randint(20, 100))
    ),
    # Rate Limiter parameters
    "index": lambda: "idx:"
    + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8))),
    "filter": lambda: "@field:{tag}",
    "default_lang": lambda: random.choice(
        ["english", "spanish", "french", "chinese", "japanese", "arabic"]
    ),
    "lang_field": lambda: "language",
    "default_score": lambda: str(random.uniform(0.1, 10.0)),
    "score_field": lambda: "score",
    "stopword": lambda: random.choice(["a", "an", "the", "and", "or", "but", "in", "on", "at"]),
    "query": lambda: random.choice(["@title:hello", "*", "@tags:{important}", "@num:[0 100]"]),
    "synonym_group_id": lambda: "group" + str(random.randint(1, 1000)),
    "term": lambda: random.choice(["word", "term", "phrase", "concept"]),
    "max_burst": lambda: str(random.randint(0, 30)),
    "count_per_period": lambda: str(random.randint(10, 1000)),
    "period": lambda: str(random.randint(1, 3600)),
    "quantity": lambda: str(random.randint(1, 10)),
    # Edge-case types for crash hunting
    "json_value": lambda: random.choice(EDGE_CASE_JSON),
    "bitfield_type": lambda: random.choice(BITFIELD_TYPES),
    "bitfield_offset": lambda: random.choice(BITFIELD_OFFSETS),
    "float_increment": lambda: random.choice(EDGE_CASE_FLOATS) if random.random() < 0.3
        else str(random.uniform(-100, 100)),
    "unix-time": lambda: str(random.choice([
        0, 1, 2147483647, 2147483648, 4294967295, 9999999999,
        random.randint(1000000000, 2000000000),
    ])),
    "unix-time-ms": lambda: str(random.choice([
        0, 1, 2147483647000, 9999999999999,
        random.randint(1000000000000, 2000000000000),
    ])),
    "protover": lambda: random.choice(["2", "3", "0", "1", "99"]),
    "clientname": lambda: "client:" + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8))
    ),
    "parameter": lambda: random.choice(CONFIG_PARAMS)[0],
    "db": lambda: str(random.randint(0, 15)),
    "pivot": lambda: pool_member(),
    "rank": lambda: str(random.randint(-100, 100)),
    "maxlen": lambda: str(random.randint(0, 1000)),
    "field_name": lambda: pool_field(),
    "field_type": lambda: random.choice(SEARCH_FIELD_TYPES),
}

# Mapping arguments to data types
ARG_TYPE_MAP = {
    "key": "key",
    "newkey": "key",
    "field": "field",
    "member": "member",
    "channel": "channel",
    "pattern": "pattern",
    "value": "value",
    "element": "element",
    "score": "score",
    "index": "index",
    "count": "count",
    "cursor": "cursor",
    "increment": "increment",
    "decrement": "decrement",
    "seconds": "seconds",
    "milliseconds": "milliseconds",
    "offset": "offset",
    "start": "start",
    "end": "end",
    "stop": "stop",
    "min": "min",
    "max": "max",
    "subcommand": "subcommand",
    "section": "section",
    "message": "message",
    "script": "script",
    "numkeys": "numkeys",
    "sha1": "sha1",
    "password": "password",
    "username": "username",
    "longitude": "longitude",
    "latitude": "latitude",
    "radius": "radius",
    "unit": "unit",
    "ID": "ID",
    "operation": "operation",
    "destkey": "key",
    "sourcekey": "key",
    "arg": "string",
    "bit": lambda: random.choice(["0", "1"]),
    # New data types
    "categoryname": lambda: random.choice(
        [
            "string",
            "list",
            "set",
            "sorted_set",
            "hash",
            "pubsub",
            "transaction",
            "connection",
            "server",
            "scripting",
        ]
    ),
    "command": lambda: random.choice(list(REDIS_COMMANDS.keys())),
    "bits": lambda: str(random.randint(1, 256)),
    "rule": lambda: random.choice(
        [
            "on",
            "off",
            "nopass",
            "+@all",
            "-@all",
            "+@string",
            "-@dangerous",
            ">password",
            "<password",
        ]
    ),
    "groupname": lambda: random.choice(GROUP_POOL) if random.random() < KEY_POOL_RATIO
        else "group:" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8))),
    "consumername": lambda: random.choice(CONSUMER_POOL) if random.random() < KEY_POOL_RATIO
        else "consumer:" + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8))),
    "min-idle-time": lambda: str(random.randint(1, 10000)),
    "ms-unix-time": lambda: str(random.randint(1000000000, 2000000000)),
    "last-id": lambda: f"{random.randint(0, 1000)}-{random.randint(0, 1000)}",
    "weight": lambda: str(random.uniform(0.1, 10.0)),
    "limit": lambda: str(random.randint(1, 100)),
    "destination": "key",
    "dst": "key",
    "src": "key",
    "item": lambda: "item:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(1, 10))
    ),
    "error_rate": lambda: str(random.uniform(0.001, 0.1)),
    "capacity": lambda: str(random.randint(100, 10000)),
    "expansion": lambda: str(random.randint(1, 5)),
    "iterator": lambda: str(random.randint(0, 100)),
    "data": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        for _ in range(random.randint(10, 50))
    ),
    "bucketsize": lambda: str(random.randint(1, 10)),
    "maxiterations": lambda: str(random.randint(10, 100)),
    "error": lambda: str(random.uniform(0.01, 0.1)),
    "probability": lambda: str(random.uniform(0.01, 0.1)),
    "width": lambda: str(random.randint(10, 100)),
    "depth": lambda: str(random.randint(5, 20)),
    "path": lambda: random.choice(["$", "$[0]", "$.field", "$.nested.field", "$..field"]),
    "indent": lambda: str(random.randint(0, 4)),
    "newline": lambda: random.choice(["\\n", "\\r\\n"]),
    "space": lambda: " ",
    "number": lambda: str(random.uniform(-100, 100)),
    "id": lambda: "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(3, 8))
    ),
    "vector": lambda: "["
    + ",".join(str(random.uniform(-1, 1)) for _ in range(random.randint(2, 10)))
    + "]",
    "dimensions": lambda: str(random.randint(2, 128)),
    "algorithm": lambda: random.choice(["FLAT", "HNSW"]),
    "m": lambda: str(random.randint(5, 50)),
    "ef_construction": lambda: str(random.randint(10, 500)),
    "distance_metric": lambda: random.choice(["L2", "IP", "COSINE"]),
    "initial_cap": lambda: str(random.randint(1000, 10000)),
    "data_type": lambda: random.choice(["FLOAT32", "FLOAT64"]),
    "ef_runtime": lambda: str(random.randint(10, 1000)),
    "attributes": lambda: '{"'
    + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8)))
    + '":"'
    + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8)))
    + '"}',
    "host": lambda: random.choice(["localhost", "127.0.0.1", "redis-server"]),
    "port": lambda: str(random.randint(1024, 65535)),
    "numreplicas": lambda: str(random.randint(0, 5)),
    "numlocal": lambda: str(random.randint(0, 5)),
    "index1": lambda: str(random.randint(0, 15)),
    "index2": lambda: str(random.randint(0, 15)),
    "timeout": lambda: str(random.randint(100, 10000)),
    "group": "groupname",
    # New data types
    "slot": lambda: str(random.randint(0, 16383)),
    "node-id": lambda: "".join(random.choice("0123456789abcdef") for _ in range(40)),
    "epoch": lambda: str(random.randint(1, 10000)),
    "subcommand": lambda: random.choice(["IMPORTING", "MIGRATING", "NODE", "STABLE"]),
    "cluster-bus-port": lambda: str(random.randint(10000, 30000)),
    "event": lambda: random.choice(
        [
            "command",
            "fast-command",
            "fork",
            "aof-fsync-always",
            "aof-write",
            "expire-cycle",
            "eviction",
        ]
    ),
    "library": lambda: "lib:"
    + "".join(random.choice(string.ascii_lowercase) for _ in range(random.randint(3, 10))),
    "function": lambda: "myfunc",
    "code": lambda: "redis.register_function('myfunc', function() return 'hello' end)",
    "payload": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        for _ in range(random.randint(20, 100))
    ),
    "shardchannel": lambda: "shard:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(3, 8))
    ),
    "option": lambda: random.choice(["ACK", "GETACK", "CAPA", "LISTENING-PORT"]),
    "key1": lambda: "key1:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(1, 10))
    ),
    "key2": lambda: "key2:"
    + "".join(
        random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(random.randint(1, 10))
    ),
    "len": lambda: str(random.randint(1, 10)),
    "path": lambda: random.choice(["/path/to/module.so", "./module.so"]),
    "name": lambda: "".join(
        random.choice(string.ascii_lowercase) for _ in range(random.randint(3, 10))
    ),
    "ip": lambda: ".".join(str(random.randint(0, 255)) for _ in range(4)),
    "frequency": lambda: str(random.randint(1, 100)),
    "serialized-value": lambda: "".join(
        random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        for _ in range(random.randint(20, 100))
    ),
    # Rate Limiter parameters
    "index": lambda: "idx:"
    + "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(random.randint(3, 8))),
    "filter": lambda: "@field:{tag}",
    "default_lang": lambda: random.choice(
        ["english", "spanish", "french", "chinese", "japanese", "arabic"]
    ),
    "lang_field": lambda: "language",
    "default_score": lambda: str(random.uniform(0.1, 10.0)),
    "score_field": lambda: "score",
    "stopword": lambda: random.choice(["a", "an", "the", "and", "or", "but", "in", "on", "at"]),
    "query": lambda: random.choice(["@title:hello", "*", "@tags:{important}", "@num:[0 100]"]),
    "synonym_group_id": lambda: "group" + str(random.randint(1, 1000)),
    "term": lambda: random.choice(["word", "term", "phrase", "concept"]),
    "max_burst": lambda: str(random.randint(0, 30)),
    "count_per_period": lambda: str(random.randint(10, 1000)),
    "period": lambda: str(random.randint(1, 3600)),
    "quantity": lambda: str(random.randint(1, 10)),
    # Edge-case type mappings
    "json_value": "json_value",
    "bitfield_type": "bitfield_type",
    "bitfield_offset": "bitfield_offset",
    "float_increment": "float_increment",
    "unix-time": "unix-time",
    "unix-time-ms": "unix-time-ms",
    "protover": "protover",
    "clientname": "clientname",
    "parameter": "parameter",
    "db": "db",
    "pivot": "pivot",
    "source": "key",
    "newkey": "key",
    "rank": "rank",
    "maxlen": "maxlen",
    "field_name": "field_name",
    "field_type": "field_type",
    "ttl": "seconds",
}


# Enhanced DATA_TYPES with special characters and escaped sequences
def enhance_data_types():
    global DATA_TYPES

    # Add functions to generate special characters and escaped strings
    DATA_TYPES.update(
        {
            "special_string": lambda: "".join(
                random.choice(string.ascii_letters + string.digits + SPECIAL_CHARS)
                for _ in range(random.randint(1, 20))
            ),
            "escaped_string": lambda: random.choice(ESCAPED_CHARS)
            + "".join(
                random.choice(string.ascii_letters + string.digits)
                for _ in range(random.randint(1, 10))
            ),
            "mixed_string": lambda: "".join(
                random.choice(
                    [
                        lambda: random.choice(string.ascii_letters + string.digits),
                        lambda: random.choice(SPECIAL_CHARS),
                        lambda: random.choice(ESCAPED_CHARS),
                    ]
                )()
                for _ in range(random.randint(5, 20))
            ),
            "binary_string": lambda: "\\x"
            + "".join(format(random.randint(0, 255), "02x") for _ in range(random.randint(1, 10))),
        }
    )

    # Create enhanced versions of existing types
    enhanced_types = {}
    for key, func in DATA_TYPES.items():
        if key.endswith("string") or key in [
            "value",
            "message",
            "element",
            "key",
            "field",
            "member",
            "pattern",
        ]:
            enhanced_types[f"special_{key}"] = lambda k=key: DATA_TYPES[k]() + random.choice(
                SPECIAL_CHARS
            )
            enhanced_types[f"escaped_{key}"] = lambda k=key: DATA_TYPES[k]() + random.choice(
                ESCAPED_CHARS
            )

    DATA_TYPES.update(enhanced_types)


# Function to load previous input cases as dictionary values
def load_input_dict():
    """Load all input files as dictionary values"""
    input_values = []
    if os.path.exists(INPUT_DIR):
        for filename in os.listdir(INPUT_DIR):
            if filename.endswith(".txt"):
                try:
                    with open(os.path.join(INPUT_DIR, filename), "r") as f:
                        for line in f:
                            line = line.strip()
                            if line:
                                parts = line.split(" ", 1)
                                if len(parts) > 1:
                                    input_values.append(parts[1])
                except Exception as e:
                    print(f"Error loading input file {filename}: {e}")
    return input_values


# ============================================================================
# COMMAND SEQUENCE PATTERNS: Known crash-prone command combinations
# ============================================================================
# Each pattern is a function that returns a list of (command, [args]) tuples.
# These represent sequences that historically triggered crashes in Dragonfly.

def _seq_multi_exec_basic():
    """Basic MULTI/EXEC transaction with mixed operations."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "value1"]),
        ("MULTI", []),
        ("SET", [k, "value2"]),
        ("GET", [k]),
        ("INCR", [pool_key(KEY_POOL_STRINGS)]),
        ("EXEC", []),
        ("GET", [k]),
    ]


def _seq_watch_multi():
    """WATCH + MULTI/EXEC - atomicity gap testing."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "original"]),
        ("WATCH", [k]),
        ("MULTI", []),
        ("SET", [k, "changed_in_tx"]),
        ("GET", [k]),
        ("EXEC", []),
    ]


def _seq_multi_eval():
    """MULTI + EVAL + EXEC - historically crashes (#3230)."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "evaltest"]),
        ("MULTI", []),
        ("EVAL", ["return redis.call('GET',KEYS[1])", "1", k]),
        ("SET", [k, "after_eval"]),
        ("EXEC", []),
    ]


def _seq_rename_with_ops():
    """RENAME during operations - atomicity issues (#5296)."""
    k1 = pool_key(KEY_POOL_STRINGS)
    k2 = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k1, "rename_test"]),
        ("SET", [k2, "existing"]),
        ("RENAME", [k1, k2]),
        ("GET", [k2]),
        ("TYPE", [k1]),
    ]


def _seq_blocking_rename():
    """Blocking cmd + RENAME - deadlock potential (#6182)."""
    lk = pool_key(KEY_POOL_LISTS)
    lk2 = pool_key(KEY_POOL_LISTS)
    return [
        ("LPUSH", [lk, "elem1", "elem2", "elem3"]),
        ("RPOPLPUSH", [lk, lk2]),
        ("RENAME", [lk, lk2]),
        ("LRANGE", [lk2, "0", "-1"]),
    ]


def _seq_json_deep_nested():
    """Deep JSON operations - freeze/crash potential (#5028)."""
    k = pool_key(KEY_POOL_JSON)
    deep = _deep_json(50)
    return [
        ("JSON.SET", [k, "$", deep]),
        ("JSON.GET", [k, "$"]),
        ("JSON.TYPE", [k, "$"]),
        ("JSON.OBJKEYS", [k, "$"]),
        ("JSON.DEL", [k, "$"]),
    ]


def _seq_json_array_ops():
    """JSON array operations - ARRPOP crash (#5026)."""
    k = pool_key(KEY_POOL_JSON)
    return [
        ("JSON.SET", [k, "$", '{"arr":[1,2,3,4,5],"nested":{"arr":[10,20,30]}}']),
        ("JSON.ARRAPPEND", [k, "$.arr", "6", "7"]),
        ("JSON.ARRPOP", [k, "$.arr", "-1"]),
        ("JSON.ARRPOP", [k, "$.arr", "0"]),
        ("JSON.ARRTRIM", [k, "$.arr", "0", "1"]),
        ("JSON.ARRINSERT", [k, "$.arr", "0", "99"]),
        ("JSON.ARRINDEX", [k, "$.arr", "99"]),
        ("JSON.ARRLEN", [k, "$.arr"]),
    ]


def _seq_json_merge():
    """JSON.MERGE operations - crash potential."""
    k = pool_key(KEY_POOL_JSON)
    return [
        ("JSON.SET", [k, "$", '{"a":1,"b":{"c":2},"d":[1,2]}']),
        ("JSON.MERGE", [k, "$", '{"b":{"e":3},"f":"new"}']),
        ("JSON.MERGE", [k, "$.b", '{"c":null}']),
        ("JSON.GET", [k, "$"]),
    ]


def _seq_stream_consumer_group():
    """Stream consumer group operations - corruption potential (#5255)."""
    sk = pool_key(KEY_POOL_STREAMS)
    grp = random.choice(GROUP_POOL)
    cons = random.choice(CONSUMER_POOL)
    return [
        ("XADD", [sk, "*", "field1", "value1"]),
        ("XADD", [sk, "*", "field2", "value2"]),
        ("XADD", [sk, "*", "field3", "value3"]),
        ("XGROUP CREATE", [sk, grp, "0", "MKSTREAM"]),
        ("XREADGROUP", ["GROUP", grp, cons, "STREAMS", sk, ">"]),
        ("XPENDING", [sk, grp]),
        ("XAUTOCLAIM", [sk, grp, cons, "0", "0-0"]),
        ("XACK", [sk, grp, "0-1"]),
        ("XINFO GROUPS", [sk]),
        ("XINFO STREAM", [sk, "FULL"]),
    ]


def _seq_stream_trim_edge():
    """Stream XTRIM edge cases."""
    sk = pool_key(KEY_POOL_STREAMS)
    return [
        ("XADD", [sk, "*", "f", "v1"]),
        ("XADD", [sk, "*", "f", "v2"]),
        ("XADD", [sk, "*", "f", "v3"]),
        ("XTRIM", [sk, "MAXLEN", "0"]),
        ("XLEN", [sk]),
        ("XADD", [sk, "*", "f", "v4"]),
        ("XTRIM", [sk, "MAXLEN", "1"]),
    ]


def _seq_bitfield_crash():
    """BITFIELD with extreme values - segfault potential (#4988)."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "bitfield_test"]),
        ("BITFIELD", [k, "SET", "u8", "0", "255"]),
        ("BITFIELD", [k, "GET", "u8", "0"]),
        ("BITFIELD", [k, "SET", "u64", "0", "18446744073709551615"]),
        ("BITFIELD", [k, "INCRBY", "u8", "0", "200"]),
        ("BITFIELD", [k, "SET", "i64", "0", "-9223372036854775808"]),
        ("BITFIELD", [k, "INCRBY", "i64", "0", "9223372036854775807"]),
        ("BITFIELD", [k, "SET", "u32", "#1", "4294967295"]),
        ("BITFIELD", [k, "OVERFLOW", "SAT", "INCRBY", "u8", "0", "255"]),
        ("BITFIELD", [k, "OVERFLOW", "WRAP", "INCRBY", "u8", "0", "255"]),
    ]


def _seq_search_create_query():
    """FT.CREATE + data + FT.SEARCH - search crash potential (#4973)."""
    idx = random.choice(INDEX_POOL)
    hk1 = pool_key(KEY_POOL_HASHES)
    hk2 = pool_key(KEY_POOL_HASHES)
    return [
        ("FT.CREATE", [idx, "ON", "HASH", "PREFIX", "1", "fz:hash:", "SCHEMA", "field:0", "TEXT", "SORTABLE", "field:1", "NUMERIC", "SORTABLE", "field:2", "TAG"]),
        ("HSET", [hk1, "field:0", "hello world test", "field:1", "42", "field:2", "tag1,tag2"]),
        ("HSET", [hk2, "field:0", "another document", "field:1", "99", "field:2", "tag3"]),
        ("FT.SEARCH", [idx, "hello"]),
        ("FT.SEARCH", [idx, "@field:1:[0 100]"]),
        ("FT.SEARCH", [idx, "@field:2:{tag1|tag2}"]),
        ("FT.SEARCH", [idx, "*", "SORTBY", "field:1", "ASC", "LIMIT", "0", "10"]),
        ("FT.INFO", [idx]),
        ("FT.DROPINDEX", [idx]),
    ]


def _seq_pfmerge_multi():
    """PFMERGE across multiple keys - multi-shard crash (#5008)."""
    keys = [pool_key(KEY_POOL_STRINGS) for _ in range(4)]
    dest = pool_key(KEY_POOL_STRINGS)
    return [
        ("PFADD", [keys[0], "a", "b", "c"]),
        ("PFADD", [keys[1], "d", "e", "f"]),
        ("PFADD", [keys[2], "a", "d", "g"]),
        ("PFADD", [keys[3], "h", "i", "j"]),
        ("PFMERGE", [dest] + keys),
        ("PFCOUNT", [dest]),
    ]


def _seq_geo_extreme():
    """GEO with extreme coordinates - UB potential (#5629, #5634)."""
    k = pool_key(KEY_POOL_GEO)
    return [
        ("GEOADD", [k, "0", "0", "origin"]),
        ("GEOADD", [k, "180", "85.05112878", "northeast_max"]),
        ("GEOADD", [k, "-180", "-85.05112878", "southwest_max"]),
        ("GEOADD", [k, "179.999999", "89.999999", "near_pole"]),
        ("GEODIST", [k, "origin", "northeast_max", "km"]),
        ("GEORADIUS", [k, "0", "0", "20000", "km", "WITHCOORD", "WITHDIST", "ASC"]),
        ("GEOSEARCH", [k, "FROMLONLAT", "0", "0", "BYRADIUS", "20000", "km", "COUNT", "100", "ASC"]),
        ("GEORADIUSBYMEMBER", [k, "origin", "20000", "km", "WITHCOORD"]),
    ]


def _seq_multi_type_rename():
    """RENAME between different data types - crash potential."""
    sk = pool_key(KEY_POOL_STRINGS)
    lk = pool_key(KEY_POOL_LISTS)
    hk = pool_key(KEY_POOL_HASHES)
    return [
        ("SET", [sk, "string_value"]),
        ("LPUSH", [lk, "list_elem"]),
        ("HSET", [hk, "f1", "v1"]),
        ("RENAME", [sk, lk]),  # string -> list key
        ("TYPE", [lk]),
        ("RENAME", [lk, hk]),  # now overwrite hash key
        ("TYPE", [hk]),
    ]


def _seq_copy_operations():
    """COPY command - relatively new (v1.30), less tested."""
    k1 = pool_key(KEY_POOL_STRINGS)
    k2 = pool_key(KEY_POOL_STRINGS)
    lk = pool_key(KEY_POOL_LISTS)
    lk2 = pool_key(KEY_POOL_LISTS)
    return [
        ("SET", [k1, "copy_source"]),
        ("COPY", [k1, k2]),
        ("COPY", [k1, k2, "REPLACE"]),
        ("GET", [k2]),
        ("LPUSH", [lk, "a", "b", "c"]),
        ("COPY", [lk, lk2, "REPLACE"]),
        ("LRANGE", [lk2, "0", "-1"]),
    ]


def _seq_sort_complex():
    """Complex SORT operations."""
    lk = pool_key(KEY_POOL_LISTS)
    dest = pool_key(KEY_POOL_LISTS)
    return [
        ("LPUSH", [lk, "3", "1", "4", "1", "5", "9", "2", "6"]),
        ("SORT", [lk, "ASC"]),
        ("SORT", [lk, "DESC", "LIMIT", "0", "3"]),
        ("SORT", [lk, "ALPHA"]),
        ("SORT", [lk, "ASC", "STORE", dest]),
        ("LRANGE", [dest, "0", "-1"]),
    ]


def _seq_hash_field_expiry():
    """Hash field expiry - Dragonfly-specific, potential edge cases."""
    hk = pool_key(KEY_POOL_HASHES)
    return [
        ("HSET", [hk, "f1", "v1", "f2", "v2", "f3", "v3"]),
        ("HEXPIRE", [hk, "1"]),
        ("HSETEX", [hk, "10", "f4", "v4"]),
        ("HGET", [hk, "f1"]),
        ("HGETALL", [hk]),
        ("HDEL", [hk, "f2"]),
        ("HLEN", [hk]),
    ]


def _seq_eval_complex():
    """Complex EVAL scenarios - Lua crash potential (CVE-2024-31449)."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "lua_test"]),
        ("EVAL", ["local x = redis.call('GET',KEYS[1]); redis.call('SET',KEYS[1],x..'_modified'); return redis.call('GET',KEYS[1])", "1", k]),
        ("EVAL", ["local t = {}; for i=1,100 do t[i] = redis.call('INCR',KEYS[1]) end; return t", "1", pool_key(KEY_POOL_STRINGS)]),
        ("EVAL", ["return redis.call('TYPE',KEYS[1])", "1", k]),
    ]


def _seq_zset_blocking():
    """Blocking zset operations - crash potential (#4356)."""
    zk = pool_key(KEY_POOL_ZSETS)
    zk2 = pool_key(KEY_POOL_ZSETS)
    return [
        ("ZADD", [zk, "1.0", "m1", "2.0", "m2", "3.0", "m3"]),
        ("ZPOPMIN", [zk]),
        ("ZPOPMAX", [zk]),
        ("ZADD", [zk2, "10", "a", "20", "b"]),
        ("ZRANGESTORE", [zk, zk2, "0", "-1"]),
        ("ZINTERSTORE", [pool_key(KEY_POOL_ZSETS), "2", zk, zk2]),
        ("ZUNIONSTORE", [pool_key(KEY_POOL_ZSETS), "2", zk, zk2, "WEIGHTS", "1", "2"]),
    ]


def _seq_multi_discard():
    """MULTI + DISCARD (instead of EXEC)."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "before_tx"]),
        ("MULTI", []),
        ("SET", [k, "in_tx"]),
        ("DISCARD", []),
        ("GET", [k]),
    ]


def _seq_set_operations():
    """Complex set operations with multiple keys."""
    s1 = pool_key(KEY_POOL_SETS)
    s2 = pool_key(KEY_POOL_SETS)
    s3 = pool_key(KEY_POOL_SETS)
    dest = pool_key(KEY_POOL_SETS)
    return [
        ("SADD", [s1, "a", "b", "c", "d"]),
        ("SADD", [s2, "c", "d", "e", "f"]),
        ("SADD", [s3, "a", "d", "f", "g"]),
        ("SINTERSTORE", [dest, s1, s2, s3]),
        ("SUNIONSTORE", [dest, s1, s2]),
        ("SDIFFSTORE", [dest, s1, s2]),
        ("SINTERCARD", ["3", s1, s2, s3, "LIMIT", "2"]),
        ("SMOVE", [s1, s2, "a"]),
    ]


def _seq_dump_restore():
    """DUMP + RESTORE - serialization edge cases."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "dump_test_value"]),
        ("DUMP", [k]),
        # RESTORE with invalid serialized data
        ("RESTORE", [pool_key(KEY_POOL_STRINGS), "0", "invalid_serialized_data"]),
    ]


# ===== LUA-FOCUSED SEQUENCE PATTERNS =====

def _seq_eval_cjson_stress():
    """EVAL with cjson encode/decode stress - memory + parsing edge cases."""
    k = pool_key(KEY_POOL_JSON)
    return [
        ("JSON.SET", [k, "$", '{"data":[1,2,3],"nested":{"a":{"b":{"c":"deep"}}}}']),
        ("EVAL", [
            "local raw = redis.call('JSON.GET',KEYS[1],'$'); "
            "local decoded = cjson.decode(raw); "
            "decoded[1].extra = string.rep('x',10000); "
            "redis.call('JSON.SET',KEYS[1],'$',cjson.encode(decoded[1])); "
            "return redis.call('JSON.GET',KEYS[1],'$')",
            "1", k
        ]),
        ("EVAL", [
            "local s = '{'; for i=1,50 do s = s..'\"k'..i..'\":{' end; "
            "s = s..'\"v\":1'; for i=1,50 do s = s..'}' end; s = s..'}'; "
            "local ok,r = pcall(cjson.decode,s); "
            "if ok then redis.call('JSON.SET',KEYS[1],'$',cjson.encode(r)) end; "
            "return {ok,type(r)}",
            "1", k
        ]),
    ]


def _seq_eval_multi_type_ops():
    """EVAL operating on multiple data types simultaneously."""
    sk = pool_key(KEY_POOL_STRINGS)
    lk = pool_key(KEY_POOL_LISTS)
    hk = pool_key(KEY_POOL_HASHES)
    zk = pool_key(KEY_POOL_ZSETS)
    return [
        ("EVAL", [
            "redis.call('SET',KEYS[1],'str_val'); "
            "redis.call('LPUSH',KEYS[2],'a','b','c'); "
            "redis.call('HSET',KEYS[3],'f1','v1','f2','v2'); "
            "redis.call('ZADD',KEYS[4],1,'m1',2,'m2'); "
            "return {"
            "redis.call('TYPE',KEYS[1]),"
            "redis.call('TYPE',KEYS[2]),"
            "redis.call('TYPE',KEYS[3]),"
            "redis.call('TYPE',KEYS[4])"
            "}",
            "4", sk, lk, hk, zk
        ]),
        # Now do type-confused operations
        ("EVAL", [
            "local results = {}; "
            "local ok1,e1 = pcall(redis.call,'INCR',KEYS[2]); results[1] = {ok1,tostring(e1)}; "
            "local ok2,e2 = pcall(redis.call,'LPUSH',KEYS[1],'x'); results[2] = {ok2,tostring(e2)}; "
            "local ok3,e3 = pcall(redis.call,'ZADD',KEYS[3],1,'m'); results[3] = {ok3,tostring(e3)}; "
            "return results",
            "4", sk, lk, hk, zk
        ]),
    ]


def _seq_eval_rename_in_lua():
    """EVAL with RENAME inside - cross-key atomicity stress."""
    k1 = pool_key(KEY_POOL_STRINGS)
    k2 = pool_key(KEY_POOL_STRINGS)
    k3 = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k1, "val1"]),
        ("SET", [k2, "val2"]),
        ("EVAL", [
            "redis.call('RENAME',KEYS[1],KEYS[2]); "
            "redis.call('SET',KEYS[1],'new_val'); "
            "redis.call('RENAME',KEYS[2],KEYS[3]); "
            "return {redis.call('GET',KEYS[1]),redis.call('GET',KEYS[2]),redis.call('GET',KEYS[3])}",
            "3", k1, k2, k3
        ]),
    ]


def _seq_eval_deep_tables():
    """EVAL returning deeply nested tables - stack depth limit testing."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "deep_test"]),
        # Approach the 128-level limit
        ("EVAL", [
            "local t = {val='leaf'}; "
            "for i=1,125 do t = {nested=t} end; "
            "return t",
            "1", k
        ]),
        # Exceed the 128-level limit
        ("EVAL", [
            "local t = {val='leaf'}; "
            "for i=1,200 do t = {nested=t} end; "
            "return t",
            "1", k
        ]),
    ]


def _seq_eval_memory_pressure():
    """EVAL scripts that create memory pressure."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        # Build large strings
        ("EVAL", [
            "local s = ''; for i=1,20000 do s = s .. string.char(math.random(65,90)) end; "
            "redis.call('SET',KEYS[1],s); return #s",
            "1", k
        ]),
        # Large table
        ("EVAL", [
            "local t = {}; for i=1,5000 do t[i] = string.rep('v',100) end; "
            "return #t",
            "1", k
        ]),
        # Pack/unpack stress
        ("EVAL", [
            "local t = {}; for i=1,200 do t[i] = cmsgpack.pack({i,string.rep('d',i)}) end; "
            "local total = 0; for i=1,200 do local d = cmsgpack.unpack(t[i]); total = total + d[1] end; "
            "return total",
            "1", k
        ]),
    ]


def _seq_eval_bitfield_from_lua():
    """EVAL calling BITFIELD - combines Lua + bitfield crash surfaces."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("EVAL", [
            "redis.call('SET',KEYS[1],'\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00'); "
            "redis.call('BITFIELD',KEYS[1],'SET','u64','0','18446744073709551615'); "
            "local r = redis.call('BITFIELD',KEYS[1],'GET','u64','0'); "
            "redis.call('BITFIELD',KEYS[1],'INCRBY','i64','0','9223372036854775807'); "
            "return r",
            "1", k
        ]),
        ("EVAL", [
            "for i=0,7 do redis.call('BITFIELD',KEYS[1],'SET','u8','#'..i,255-i) end; "
            "local r = {}; for i=0,7 do r[i+1] = redis.call('BITFIELD',KEYS[1],'GET','u8','#'..i) end; "
            "return r",
            "1", k
        ]),
    ]


def _seq_eval_stream_ops():
    """EVAL with stream operations - complex state from Lua."""
    sk = pool_key(KEY_POOL_STREAMS)
    return [
        ("EVAL", [
            "for i=1,5 do redis.call('XADD',KEYS[1],'*','idx',i,'data','val'..i) end; "
            "local len = redis.call('XLEN',KEYS[1]); "
            "local range = redis.call('XRANGE',KEYS[1],'-','+'); "
            "redis.call('XTRIM',KEYS[1],'MAXLEN','2'); "
            "return {len, redis.call('XLEN',KEYS[1]), range}",
            "1", sk
        ]),
    ]


def _seq_eval_pcall_chain():
    """EVAL with nested pcall chains - error propagation stress."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("EVAL", [
            "local results = {}; "
            "local cmds = {'SET','GET','INCR','LPUSH','SADD','ZADD','HSET','DEL','TYPE','RENAME'}; "
            "for i,cmd in ipairs(cmds) do "
            "  local ok,r = pcall(redis.call,cmd,KEYS[1]); "
            "  results[i] = {cmd,ok,tostring(r)} "
            "end; "
            "return results",
            "1", k
        ]),
    ]


def _seq_evalsha_invalid():
    """EVALSHA with invalid/corrupted SHA - error handling edge cases."""
    k = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k, "evalsha_test"]),
        # Valid-looking but non-existent SHA
        ("EVALSHA", ["0000000000000000000000000000000000000000", "1", k]),
        # Short SHA
        ("EVALSHA", ["abc", "0"]),
        # Non-hex SHA
        ("EVALSHA", ["zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "1", k]),
        # SCRIPT EXISTS check
        ("SCRIPT", ["EXISTS", "0000000000000000000000000000000000000000"]),
    ]


def _seq_multi_with_eval():
    """MULTI wrapping EVAL - transaction + scripting interaction (#3230)."""
    k1 = pool_key(KEY_POOL_STRINGS)
    k2 = pool_key(KEY_POOL_STRINGS)
    return [
        ("SET", [k1, "multi_eval_v1"]),
        ("MULTI", []),
        ("EVAL", ["return redis.call('GET',KEYS[1])", "1", k1]),
        ("SET", [k2, "between_evals"]),
        ("EVAL", ["redis.call('SET',KEYS[1],'modified_by_eval'); return redis.call('GET',KEYS[1])", "1", k1]),
        ("EXEC", []),
        ("GET", [k1]),
    ]


# All sequence pattern generators
COMMAND_SEQUENCES = [
    _seq_multi_exec_basic,
    _seq_watch_multi,
    _seq_multi_eval,
    _seq_rename_with_ops,
    _seq_blocking_rename,
    _seq_json_deep_nested,
    _seq_json_array_ops,
    _seq_json_merge,
    _seq_stream_consumer_group,
    _seq_stream_trim_edge,
    _seq_bitfield_crash,
    _seq_search_create_query,
    _seq_pfmerge_multi,
    _seq_geo_extreme,
    _seq_multi_type_rename,
    _seq_copy_operations,
    _seq_sort_complex,
    _seq_hash_field_expiry,
    _seq_eval_complex,
    _seq_zset_blocking,
    _seq_multi_discard,
    _seq_set_operations,
    _seq_dump_restore,
    # Lua-focused sequences
    _seq_eval_cjson_stress,
    _seq_eval_multi_type_ops,
    _seq_eval_rename_in_lua,
    _seq_eval_deep_tables,
    _seq_eval_memory_pressure,
    _seq_eval_bitfield_from_lua,
    _seq_eval_stream_ops,
    _seq_eval_pcall_chain,
    _seq_evalsha_invalid,
    _seq_multi_with_eval,
]

# Probability of inserting a sequence pattern into a test case (0-1)
SEQUENCE_RATIO = float(os.getenv("SEQUENCE_RATIO", "0.4"))
