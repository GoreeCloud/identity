// SPDX-License-Identifier: Apache-2.0
package com.goreecloud.identity

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.graphics.Paint
import android.media.ExifInterface
import android.net.Uri
import android.os.Build
import java.io.ByteArrayOutputStream
import kotlin.math.max
import kotlin.math.min

/** The person's photo as the server keeps it, and since when. */
internal class Photo(val at: Long, val bytes: ByteArray) {
    fun save(): String = "$at " + android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
    companion object {
        /** The server draws every photo in this size. */
        const val SIDE = 512
        fun load(text: String): Photo? = try { text.split(' ', limit = 2).let { Photo(it[0].toLong(), android.util.Base64.decode(it[1], android.util.Base64.NO_WRAP)) } } catch (_: Exception) { null }
    }
}

/**
 * Where a picture lies under the round frame. x and y are in frame widths from the middle, so the same place counts
 * for the screen and for the finished photo. The picture always fills the frame.
 */
internal data class Placing(val width: Int, val height: Int, val x: Float = 0f, val y: Float = 0f, val zoom: Float = 1f, val turn: Int = 0) {
    private val scale get() = zoom / min(width, height)
    private fun inside(): Placing {
        val across = if (turn % 2 == 0) width else height; val down = if (turn % 2 == 0) height else width
        fun far(length: Int, at: Float) = max(0f, (length * scale - 1) / 2).let { at.coerceIn(-it, it) }
        return copy(x = far(across, x), y = far(down, y))
    }
    fun moved(dx: Float, dy: Float) = copy(x = x + dx, y = y + dy).inside()
    fun sized(to: Float): Placing { val next = to.coerceIn(1f, 4f); return copy(zoom = next, x = x * next / zoom, y = y * next / zoom).inside() }
    fun turned() = copy(turn = (turn + 1) % 4, x = -y, y = x).inside()
    /** From the picture to a square of this size whose middle part, "frame" wide, is the round frame. */
    fun matrix(whole: Float, frame: Float) = Matrix().apply {
        postTranslate(-width / 2f, -height / 2f); postScale(scale * frame, scale * frame); postRotate(turn * 90f); postTranslate(whole / 2 + x * frame, whole / 2 + y * frame)
    }
}

/** The finished photo: a new picture, so nothing hidden in the old file comes along. */
internal fun cut(picture: Bitmap, at: Placing): ByteArray {
    val side = Photo.SIDE.toFloat(); val made = Bitmap.createBitmap(Photo.SIDE, Photo.SIDE, Bitmap.Config.ARGB_8888)
    android.graphics.Canvas(made).apply { drawColor(0xFF0C1222.toInt()); drawBitmap(picture, at.matrix(side, side), Paint(Paint.FILTER_BITMAP_FLAG or Paint.ANTI_ALIAS_FLAG)) }
    return ByteArrayOutputStream().also { made.compress(Bitmap.CompressFormat.JPEG, 92, it); made.recycle() }.toByteArray()
}

private const val LARGEST = 2048

/** Opens a picture that the person chose, the right way up and not larger than needed. Not for the main thread. */
internal fun openPicture(context: Context, from: Uri): Bitmap {
    val wrong = "This picture cannot be opened here. Choose another one."
    val picture = try {
        if (Build.VERSION.SDK_INT >= 28) ImageDecoder.decodeBitmap(ImageDecoder.createSource(context.contentResolver, from)) { decoder, about, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            decoder.setTargetSampleSize(sample(about.size.width, about.size.height))
        } else {
            val size = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            context.contentResolver.openInputStream(from).use { BitmapFactory.decodeStream(it, null, size) }
            val plain = context.contentResolver.openInputStream(from).use { BitmapFactory.decodeStream(it, null, BitmapFactory.Options().apply { inSampleSize = sample(size.outWidth, size.outHeight) }) }!!
            val turn = context.contentResolver.openInputStream(from).use { when (ExifInterface(it!!).getAttributeInt(ExifInterface.TAG_ORIENTATION, 0)) { 3 -> 180f; 6 -> 90f; 8 -> 270f; else -> 0f } }
            if (turn == 0f) plain else Bitmap.createBitmap(plain, 0, 0, plain.width, plain.height, Matrix().apply { postRotate(turn) }, true)
        }
    } catch (e: Exception) { fail("picture", wrong, e) } catch (e: OutOfMemoryError) { fail("picture", wrong, e) }
    if (min(picture.width, picture.height) < 64) fail("picture", "This picture is too small. Choose a larger one.")
    return picture
}
internal fun sample(width: Int, height: Int): Int { var n = 1; while (max(width, height) / n > LARGEST) n *= 2; return n }
