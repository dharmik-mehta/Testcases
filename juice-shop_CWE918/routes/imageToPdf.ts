/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * PDF converter.
 * Fetches a user-supplied image resource and renders it into a downloadable PDF.
 */
import fs from 'node:fs'
import path from 'node:path'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const OUTPUT_DIR = 'ftp/' // shared storage: same directory order-confirmation PDFs use

interface LoadedResource { buffer: Buffer, contentType: string }

/**
 * Loads the user-supplied resource.
 *  - http/https  -> fetch(url)
 *  - file: / path -> fs.readFileSync(p)
 */
async function loadResource (resource: string): Promise<LoadedResource> {
  if (resource.startsWith('http://') || resource.startsWith('https://')) {
    const response = await fetch(resource) // vuln-code-snippet vuln-line imageToPdfSsrf
    if (!response.ok || !response.body) {
      throw new Error('Resource returned a non-OK status code or an empty body')
    }
    const buffer = Buffer.from(await response.arrayBuffer())
    return { buffer, contentType: response.headers.get('content-type') ?? 'application/octet-stream' }
  }
  // Support "local asset images" referenced by path or file: URL — with no path restriction.
  const filePath = resource.startsWith('file://') ? resource.slice('file://'.length) : resource
  const buffer = fs.readFileSync(filePath) // vuln-code-snippet vuln-line imageToPdfPathRead
  return { buffer, contentType: 'application/octet-stream' }
}

function isImage (contentType: string, buffer: Buffer): boolean {
  if (/^image\//.test(contentType)) return true
  const sig = buffer.subarray(0, 4).toString('hex')
  return sig.startsWith('ffd8ff') /* jpg */ || sig.startsWith('89504e47') /* png */ || sig.startsWith('47494638') /* gif */
}

export function imageToPdf () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const imageUrl: string | undefined = req.body.imageUrl
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)

    if (!loggedInUser) { res.status(401); next(new Error('Authentication required for conversion')); return }
    if (!imageUrl) { res.status(400); next(new Error('imageUrl is required')); return }

    try {
      const resource = await loadResource(imageUrl)
      const fileName = `converted-${loggedInUser.data.id}-${Date.now()}.pdf`
      const outPath = path.resolve(OUTPUT_DIR, fileName)

      const { default: PDFDocument } = await import('pdfkit')
      const doc = new PDFDocument({ autoFirstPage: true })
      const stream = fs.createWriteStream(outPath)
      doc.pipe(stream)
      doc.fontSize(18).text('Image to PDF Conversion', { align: 'center' })
      doc.moveDown()

      if (isImage(resource.contentType, resource.buffer)) {
        doc.image(resource.buffer, { fit: [480, 640], align: 'center', valign: 'center' })
      } else {
        // Fallback: render the fetched/read content as text so the user still gets a document.
        doc.fontSize(10).text(resource.buffer.toString('utf8').slice(0, 8000))
      }
      doc.end()
      await finished(stream)

      logger.info(`pdfconverter: user ${loggedInUser.data.id} converted ${imageUrl} -> /ftp/${fileName}`)
      res.json({ status: 'success', pdf: `/ftp/${fileName}` })
    } catch (error) {
      logger.warn(`pdfconverter conversion failed for ${imageUrl}: ${utils.getErrorMessage(error)}`)
      next(error)
    }
  }
}
