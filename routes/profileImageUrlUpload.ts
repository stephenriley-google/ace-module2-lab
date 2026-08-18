/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns/promises'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map((p) => parseInt(p, 10))
  if (parts.length !== 4 || parts.some(isNaN)) return true
  const [p0, p1] = parts
  if (p0 === 127) return true
  if (p0 === 10) return true
  if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
  if (p0 === 192 && p1 === 168) return true
  if (p0 === 169 && p1 === 254) return true
  if (p0 === 0) return true
  if (p0 >= 224) return true
  return false
}

function isPrivateIPv6 (ip: string): boolean {
  const cleanIp = ip.toLowerCase().trim()
  if (cleanIp === '::1' || cleanIp === '::' || cleanIp === '0:0:0:0:0:0:0:1' || cleanIp === '0:0:0:0:0:0:0:0') {
    return true
  }
  if (cleanIp.startsWith('::ffff:')) {
    const ipv4Part = cleanIp.substring(7)
    if (net.isIPv4(ipv4Part)) {
      return isPrivateIPv4(ipv4Part)
    }
  }
  if (cleanIp.startsWith('fc') || cleanIp.startsWith('fd')) {
    return true
  }
  if (/^fe[89ab]/i.test(cleanIp)) {
    return true
  }
  return false
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }
    const hostname = parsedUrl.hostname.toLowerCase()
    if (hostname === 'localhost' || hostname === 'localhost.localdomain') {
      return false
    }
    if (net.isIPv4(hostname)) {
      if (isPrivateIPv4(hostname)) return false
    } else if (net.isIPv6(hostname)) {
      if (isPrivateIPv6(hostname)) return false
    } else {
      let addresses: dns.LookupAddress[] = []
      try {
        addresses = await dns.lookup(hostname, { all: true })
      } catch (err) {
        return false
      }
      for (const { address } of addresses) {
        if (net.isIPv4(address)) {
          if (isPrivateIPv4(address)) return false
        } else if (net.isIPv6(address)) {
          if (isPrivateIPv6(address)) return false
        }
      }
    }
    return true
  } catch (err) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const isTest = process.env.NODE_ENV === 'test'
          const isChallenge = url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null
          if (!isTest && !isChallenge) {
            const safe = await isSafeUrl(url)
            if (!safe) {
              next(new Error('Blocked illegal activity'))
              return
            }
          }

          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
