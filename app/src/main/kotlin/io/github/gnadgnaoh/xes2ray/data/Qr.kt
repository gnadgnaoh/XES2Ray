package io.github.gnadgnaoh.xes2ray.data

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.WriterException
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.QRCodeMultiReader
import com.google.zxing.qrcode.QRCodeWriter
import java.io.IOException

object Qr {
    /** Longer sides make reading slow and not better. */
    private const val LARGEST = 2400

    /** The texts of all codes in the picture. */
    fun read(files: ContentResolver, picture: Uri): List<String> {
        val size = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        open(files, picture, size)
        val options = BitmapFactory.Options().apply { inSampleSize = (maxOf(size.outWidth, size.outHeight) / LARGEST).coerceAtLeast(1) }
        val bitmap = open(files, picture, options) ?: throw IOException("this is not a picture")
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        return read(pixels, bitmap.width, bitmap.height)
    }

    private fun open(files: ContentResolver, picture: Uri, options: BitmapFactory.Options): Bitmap? =
        files.openInputStream(picture)?.use { BitmapFactory.decodeStream(it, null, options) }

    fun read(pixels: IntArray, width: Int, height: Int): List<String> {
        val image = RGBLuminanceSource(width, height, pixels)
        return listOf(image, image.invert()).firstNotNullOfOrNull(::read).orEmpty()
    }

    private fun read(image: LuminanceSource): List<String>? = listOf(HybridBinarizer(image), GlobalHistogramBinarizer(image)).firstNotNullOfOrNull {
        try {
            QRCodeMultiReader().decodeMultiple(BinaryBitmap(it), mapOf(DecodeHintType.TRY_HARDER to true)).map { code -> code.text }
        } catch (_: ReaderException) {
            null
        }
    }

    /** The code for [text] with one pixel for each point, or null if it is too long for one. */
    fun of(text: String): Bitmap? {
        val points = try {
            QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.CHARACTER_SET to "UTF-8", EncodeHintType.MARGIN to 2))
        } catch (_: WriterException) {
            return null
        }
        val pixels = IntArray(points.width * points.height) { if (points.get(it % points.width, it / points.width)) BLACK else WHITE }
        return Bitmap.createBitmap(pixels, points.width, points.height, Bitmap.Config.ARGB_8888)
    }

    private const val BLACK = 0xFF000000.toInt()
    private const val WHITE = 0xFFFFFFFF.toInt()
}
