/*!
 * cookie-session
 * Copyright(c) 2013 Jonathan Ong
 * Copyright(c) 2014-2017 Douglas Christopher Wilson
 * MIT Licensed
 */

'use strict'

/**
 * Module dependencies.
 * @private
 */

var Buffer = require('safe-buffer').Buffer
var debug = require('debug')('cookie-session')
var Cookies = require('cookies')
var Keygrip = require('keygrip')
var onHeaders = require('on-headers')

/**
 * Key object fields.
 * @private
 */

var KEY_FIELDS = ['key', 'secret', 'value']
var EXPIRY_FIELDS = [
  'expires', 'expiresAt', 'expiresOn', 'expireAt', 'expireOn', 'expiredAt',
  'expiry', 'expiration', 'expirationTime', 'validUntil', 'validTo', 'validTill',
  'notAfter', 'retireAt', 'retireOn', 'retiredAt', 'retireTime', 'retirementTime',
  'offlineAt', 'offlineTime', 'decommissionAt', 'decommissionedAt', 'sunsetAt',
  'deadline', 'endAt', 'until'
]
var ITEM_GRACE_FIELDS = [
  'keyGracePeriod', 'keyGracePeriodMs', 'keyGrace', 'keyGraceMs',
  'gracePeriod', 'gracePeriodMs', 'grace', 'graceMs'
]
var OPTION_GRACE_FIELDS = ITEM_GRACE_FIELDS.concat([
  'keyExpiryGrace', 'keyRotationGrace', 'keyRotationGracePeriod',
  'rotationGrace', 'rotationGracePeriod'
])

/**
 * Module exports.
 * @public
 */

module.exports = cookieSession

/**
 * Create a new cookie session middleware.
 *
 * @param {object} [options]
 * @param {boolean} [options.httpOnly=true]
 * @param {array|object} [options.keys]
 * @param {number} [options.keyGracePeriod=0]
 * @param {string} [options.name=session] Name of the cookie to use
 * @param {boolean} [options.overwrite=true]
 * @param {string} [options.secret]
 * @param {boolean} [options.signed=true]
 * @return {function} middleware
 * @public
 */

function cookieSession (options) {
  var opts = options || {}

  // cookie name
  var name = opts.name || 'session'

  // secrets
  var keys = opts.keys
  if (!keys && opts.secret) keys = [opts.secret]

  // defaults
  if (opts.overwrite == null) opts.overwrite = true
  if (opts.httpOnly == null) opts.httpOnly = true
  if (opts.signed == null) opts.signed = true

  if (!keys && opts.signed) throw new Error('.keys required.')

  debug('session options %j', opts)

  return function _cookieSession (req, res, next) {
    // take a single current-time view for the entire request
    var now = Date.now()
    var requestKeys = getRequestKeys(keys, opts, now)
    var cookies = new Cookies(req, res, {
      keys: requestKeys
    })
    var sess

    // for overriding
    req.sessionOptions = Object.create(opts)

    // define req.session getter / setter
    Object.defineProperty(req, 'session', {
      configurable: true,
      enumerable: true,
      get: getSession,
      set: setSession
    })

    function getSession () {
      // already retrieved
      if (sess) {
        return sess
      }

      // unset
      if (sess === false) {
        return null
      }

      // get session
      if ((sess = tryGetSession(cookies, name, req.sessionOptions))) {
        return sess
      }

      // create session
      debug('new session')
      return (sess = Session.create())
    }

    function setSession (val) {
      if (val == null) {
        // unset session
        sess = false
        return val
      }

      if (typeof val === 'object') {
        // create a new session
        sess = Session.create(val)
        return sess
      }

      throw new Error('req.session can only be set as null or an object.')
    }

    onHeaders(res, function setHeaders () {
      if (sess === undefined) {
        // not accessed
        return
      }

      try {
        if (sess === false) {
          // remove
          debug('remove %s', name)
          cookies.set(name, '', req.sessionOptions)
        } else if ((!sess.isNew || sess.isPopulated) && sess.isChanged) {
          // save populated or non-new changed session
          debug('save %s', name)
          cookies.set(name, Session.serialize(sess), req.sessionOptions)
        }
      } catch (e) {
        debug('error saving session %s', e.message)
      }
    })

    next()
  }
};

/**
 * Build the key view used for this request.
 *
 * Legacy string entries are treated as keys without an expiration. Object
 * entries provide a key and optional expiration, with an optional per-key or
 * global grace period measured in milliseconds.
 *
 * @param {array|object} keys
 * @param {object} opts
 * @param {number} now
 * @return {array|object}
 * @private
 */

function getRequestKeys (keys, opts, now) {
  if (!Array.isArray(keys)) {
    // already a Keygrip (or compatible signing object)
    return keys
  }

  var defaultGrace = getGrace(opts, OPTION_GRACE_FIELDS, 0)
  var activeKeys = []

  for (var i = 0; i < keys.length; i++) {
    var item = normalizeKey(keys[i], defaultGrace)

    if (isKeyActive(item, now)) {
      activeKeys.push(item.key)
    }
  }

  if (!activeKeys.length) {
    return {
      sign: function sign () {
        throw new Error('.keys required.')
      },
      index: function index () {
        return -1
      },
      verify: function verify () {
        return false
      }
    }
  }

  return new Keygrip(activeKeys)
}

/**
 * Normalize a single key entry.
 *
 * @param {string|array|object} entry
 * @param {number} defaultGrace
 * @return {object}
 * @private
 */

function normalizeKey (entry, defaultGrace) {
  if (typeof entry === 'string') {
    return {
      key: entry,
      expires: Infinity,
      grace: defaultGrace
    }
  }

  if (Array.isArray(entry)) {
    return {
      key: entry[0],
      expires: toTime(entry[1]),
      grace: entry.length > 2 ? toNumber(entry[2], defaultGrace) : defaultGrace
    }
  }

  if (entry && typeof entry === 'object') {
    var key = getValue(entry, KEY_FIELDS)
    var expires = getValue(entry, EXPIRY_FIELDS)
    var grace = getValue(entry, ITEM_GRACE_FIELDS)

    return {
      key: key,
      expires: toTime(expires),
      grace: grace == null ? defaultGrace : toNumber(grace, defaultGrace)
    }
  }

  throw new TypeError('Invalid session key entry.')
}

/**
 * Determine if a key is still active.
 *
 * @param {object} item
 * @param {number} now
 * @return {boolean}
 * @private
 */

function isKeyActive (item, now) {
  if (typeof item.key !== 'string') {
    throw new TypeError('Invalid session key entry.')
  }

  if (item.expires === Infinity) {
    return true
  }

  return !isNaN(item.expires) && now < item.expires + item.grace
}

/**
 * Get a defined field from an object.
 *
 * @param {object} obj
 * @param {array} fields
 * @return {*}
 * @private
 */

function getValue (obj, fields) {
  for (var i = 0; i < fields.length; i++) {
    if (obj[fields[i]] != null) {
      return obj[fields[i]]
    }
  }
}

/**
 * Get a grace period in milliseconds.
 *
 * @param {object} obj
 * @param {array} fields
 * @param {number} fallback
 * @return {number}
 * @private
 */

function getGrace (obj, fields, fallback) {
  var value = getValue(obj, fields)
  return value == null ? fallback : toNumber(value, fallback)
}

/**
 * Convert a value to a millisecond timestamp.
 *
 * @param {*} value
 * @return {number}
 * @private
 */

function toTime (value) {
  if (value == null) {
    return Infinity
  }

  if (value instanceof Date) {
    return value.getTime()
  }

  if (typeof value === 'number') {
    return isFinite(value) ? value : Infinity
  }

  if (typeof value === 'string') {
    var numeric = Number(value)

    if (value.trim() !== '' && !isNaN(numeric)) {
      return numeric
    }

    var parsed = Date.parse(value)
    return isNaN(parsed) ? NaN : parsed
  }

  return NaN
}

/**
 * Convert a value to a number.
 *
 * @param {*} value
 * @param {number} fallback
 * @return {number}
 * @private
 */

function toNumber (value, fallback) {
  var number = Number(value)
  return isNaN(number) ? fallback : number
}

/**
 * Session model.
 *
 * @param {Context} ctx
 * @param {Object} obj
 * @private
 */

function Session (ctx, obj) {
  Object.defineProperty(this, '_ctx', {
    value: ctx
  })

  if (obj) {
    for (var key in obj) {
      if (!(key in this)) {
        this[key] = obj[key]
      }
    }
  }
}

/**
 * Create new session.
 * @private
 */

Session.create = function create (obj) {
  var ctx = new SessionContext()
  return new Session(ctx, obj)
}

/**
 * Create session from serialized form.
 * @private
 */

Session.deserialize = function deserialize (str) {
  var ctx = new SessionContext()
  var obj = decode(str)

  ctx._new = false
  ctx._val = str

  return new Session(ctx, obj)
}

/**
 * Serialize a session to a string.
 * @private
 */

Session.serialize = function serialize (sess) {
  return encode(sess)
}

/**
 * Return if the session is changed for this request.
 *
 * @return {Boolean}
 * @public
 */

Object.defineProperty(Session.prototype, 'isChanged', {
  get: function getIsChanged () {
    return this._ctx._new || this._ctx._val !== Session.serialize(this)
  }
})

/**
 * Return if the session is new for this request.
 *
 * @return {Boolean}
 * @public
 */

Object.defineProperty(Session.prototype, 'isNew', {
  get: function getIsNew () {
    return this._ctx._new
  }
})

/**
 * populated flag, which is just a boolean alias of .length.
 *
 * @return {Boolean}
 * @public
 */

Object.defineProperty(Session.prototype, 'isPopulated', {
  get: function getIsPopulated () {
    return Object.keys(this).length > 0
  }
})

/**
 * Session context to store metadata.
 *
 * @private
 */

function SessionContext () {
  this._new = true
  this._val = undefined
}

/**
 * Decode the base64 cookie value to an object.
 *
 * @param {String} string
 * @return {Object}
 * @private
 */

function decode (string) {
  var body = Buffer.from(string, 'base64').toString('utf8')
  return JSON.parse(body)
}

/**
 * Encode an object into a base64-encoded JSON string.
 *
 * @param {Object} body
 * @return {String}
 * @private
 */

function encode (body) {
  var str = JSON.stringify(body)
  return Buffer.from(str).toString('base64')
}

/**
 * Try getting a session from a cookie.
 * @private
 */

function tryGetSession (cookies, name, opts) {
  var str = cookies.get(name, opts)

  if (!str) {
    return undefined
  }

  debug('parse %s', str)

  try {
    return Session.deserialize(str)
  } catch (err) {
    return undefined
  }
}
