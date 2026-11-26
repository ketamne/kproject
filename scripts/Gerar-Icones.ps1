[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$brandingDir = Join-Path $projectRoot 'assets\branding'

if (-not (Test-Path -LiteralPath $brandingDir)) {
    New-Item -ItemType Directory -Path $brandingDir -Force | Out-Null
}

$rootOriginal = Join-Path $projectRoot 'Gemini_Generated_Image_to6z4gto6z4gto6z.jfif'
$targetOriginal = Join-Path $brandingDir 'ketamin-logo-original.jfif'

if (Test-Path -LiteralPath $rootOriginal) {
    Move-Item -LiteralPath $rootOriginal -Destination $targetOriginal -Force
}

if (-not (Test-Path -LiteralPath $targetOriginal)) {
    throw "Imagem original nao encontrada em $targetOriginal"
}

Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;

public static class KetaminIconGenerator
{
    public class PaletteInfo
    {
        public string BlueHex;
        public int BlueR;
        public int BlueG;
        public int BlueB;
        public string BlackHex;
        public string WhiteHex;
        public int Width;
        public int Height;
        public Rectangle FullBounds;
        public Rectangle SquareBounds;
        public Rectangle KBounds;
    }

    public static byte[] StripPngMetadata(byte[] pngBytes)
    {
        byte[] sig = new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 };
        for (int i = 0; i < 8; i++)
        {
            if (pngBytes[i] != sig[i])
                throw new InvalidDataException("Assinatura PNG invalida.");
        }

        using (MemoryStream ms = new MemoryStream())
        {
            ms.Write(sig, 0, 8);
            int pos = 8;
            while (pos + 8 <= pngBytes.Length)
            {
                int len = (pngBytes[pos] << 24) | (pngBytes[pos + 1] << 16) | (pngBytes[pos + 2] << 8) | pngBytes[pos + 3];
                string type = System.Text.Encoding.ASCII.GetString(pngBytes, pos + 4, 4);
                int totalChunkBytes = 4 + 4 + len + 4;
                if (pos + totalChunkBytes > pngBytes.Length)
                    throw new InvalidDataException("Chunk PNG truncado: " + type);

                if (type == "IHDR" || type == "IDAT" || type == "IEND")
                {
                    ms.Write(pngBytes, pos, totalChunkBytes);
                }
                pos += totalChunkBytes;
                if (type == "IEND")
                    break;
            }
            return ms.ToArray();
        }
    }

    public static void SaveCleanPng(Bitmap bmp, string path)
    {
        using (MemoryStream ms = new MemoryStream())
        {
            bmp.Save(ms, ImageFormat.Png);
            byte[] clean = StripPngMetadata(ms.ToArray());
            File.WriteAllBytes(path, clean);
        }
    }

    private static byte[] LoadBytes(Bitmap bmp, out BitmapData data)
    {
        Rectangle rect = new Rectangle(0, 0, bmp.Width, bmp.Height);
        data = bmp.LockBits(rect, ImageLockMode.ReadWrite, PixelFormat.Format32bppArgb);
        int bytes = Math.Abs(data.Stride) * bmp.Height;
        byte[] buffer = new byte[bytes];
        Marshal.Copy(data.Scan0, buffer, 0, bytes);
        return buffer;
    }

    private static void SaveBytes(Bitmap bmp, BitmapData data, byte[] buffer)
    {
        Marshal.Copy(buffer, 0, data.Scan0, buffer.Length);
        bmp.UnlockBits(data);
    }

    public static PaletteInfo ProcessAll(string sourcePath, string outDir)
    {
        Bitmap rawBmp = new Bitmap(sourcePath);
        int w = rawBmp.Width;
        int h = rawBmp.Height;
        Bitmap fullBmp = new Bitmap(w, h, PixelFormat.Format32bppArgb);
        using (Graphics g = Graphics.FromImage(fullBmp))
        {
            g.DrawImage(rawBmp, 0, 0, w, h);
        }
        rawBmp.Dispose();

        BitmapData fullData;
        byte[] buf = LoadBytes(fullBmp, out fullData);
        int stride = fullData.Stride;

        // 1. Amostrar a cor azul das maos
        List<int> rList = new List<int>();
        List<int> gList = new List<int>();
        List<int> bList = new List<int>();
        for (int y = 0; y < h; y += 2)
        {
            int row = y * stride;
            for (int x = 0; x < w; x += 2)
            {
                int idx = row + x * 4;
                int b = buf[idx];
                int g = buf[idx + 1];
                int r = buf[idx + 2];
                if (b > 180 && (b - r) > 130 && r < 70)
                {
                    rList.Add(r);
                    gList.Add(g);
                    bList.Add(b);
                }
            }
        }
        rList.Sort();
        gList.Sort();
        bList.Sort();
        int blueR = rList[rList.Count / 2];
        int blueG = gList[gList.Count / 2];
        int blueB = bList[bList.Count / 2];

        // 2. Flood fill a partir dos 4 cantos para identificar o fundo branco externo
        bool[] extPure = new bool[w * h];
        Queue<int> q = new Queue<int>();
        int[] corners = new int[] { 0, w - 1, (h - 1) * w, (h - 1) * w + (w - 1) };
        foreach (int c in corners)
        {
            extPure[c] = true;
            q.Enqueue(c);
        }

        int[] dx8 = new int[] { -1, 0, 1, -1, 1, -1, 0, 1 };
        int[] dy8 = new int[] { -1, -1, -1, 0, 0, 1, 1, 1 };

        while (q.Count > 0)
        {
            int cur = q.Dequeue();
            int cx = cur % w;
            int cy = cur / w;
            for (int d = 0; d < 8; d++)
            {
                int nx = cx + dx8[d];
                int ny = cy + dy8[d];
                if (nx < 0 || nx >= w || ny < 0 || ny >= h) continue;
                int npos = ny * w + nx;
                if (extPure[npos]) continue;

                int idx = ny * stride + nx * 4;
                int b = buf[idx];
                int g = buf[idx + 1];
                int r = buf[idx + 2];

                if (r > 190 && g > 200 && b > 210)
                {
                    extPure[npos] = true;
                    q.Enqueue(npos);
                }
            }
        }

        int[] dist = new int[w * h];
        for (int i = 0; i < dist.Length; i++) dist[i] = -1;
        for (int i = 0; i < extPure.Length; i++)
        {
            if (extPure[i])
            {
                dist[i] = 0;
                q.Enqueue(i);
            }
        }

        int maxBand = 6;
        while (q.Count > 0)
        {
            int cur = q.Dequeue();
            int cd = dist[cur];
            if (cd >= maxBand) continue;
            int cx = cur % w;
            int cy = cur / w;
            for (int d = 0; d < 8; d++)
            {
                int nx = cx + dx8[d];
                int ny = cy + dy8[d];
                if (nx < 0 || nx >= w || ny < 0 || ny >= h) continue;
                int npos = ny * w + nx;
                if (dist[npos] != -1) continue;
                dist[npos] = cd + 1;
                q.Enqueue(npos);
            }
        }

        // Descontaminar cor e aplicar rampa suave de alpha na borda externa
        for (int y = 0; y < h; y++)
        {
            int row = y * stride;
            int yw = y * w;
            for (int x = 0; x < w; x++)
            {
                int d = dist[yw + x];
                if (d == -1) continue;

                int idx = row + x * 4;
                int b = buf[idx];
                int g = buf[idx + 1];
                int r = buf[idx + 2];

                if (d == 0 && r > 238 && g > 238 && b > 238)
                {
                    buf[idx] = 0;
                    buf[idx + 1] = 0;
                    buf[idx + 2] = 0;
                    buf[idx + 3] = 0;
                    continue;
                }

                bool isBlueEdge = (b - r) > 22;
                if (isBlueEdge)
                {
                    if (r <= blueR + 3)
                    {
                        buf[idx + 3] = 255;
                    }
                    else
                    {
                        double rawAlpha = (255.0 - r) / (255.0 - blueR);
                        double alpha = (rawAlpha - 0.12) / 0.82;
                        if (alpha <= 0.0)
                        {
                            buf[idx] = 0;
                            buf[idx + 1] = 0;
                            buf[idx + 2] = 0;
                            buf[idx + 3] = 0;
                        }
                        else
                        {
                            if (alpha > 1.0) alpha = 1.0;
                            buf[idx] = (byte)blueB;
                            buf[idx + 1] = (byte)blueG;
                            buf[idx + 2] = (byte)blueR;
                            buf[idx + 3] = (byte)Math.Round(alpha * 255.0);
                        }
                    }
                }
                else
                {
                    int maxC = Math.Max(r, Math.Max(g, b));
                    double rawAlpha = (255.0 - maxC) / (255.0 - 15.0);
                    double alpha = (rawAlpha - 0.12) / 0.82;
                    if (alpha <= 0.0)
                    {
                        buf[idx] = 0;
                        buf[idx + 1] = 0;
                        buf[idx + 2] = 0;
                        buf[idx + 3] = 0;
                    }
                    else
                    {
                        if (alpha > 1.0) alpha = 1.0;
                        buf[idx] = 0;
                        buf[idx + 1] = 0;
                        buf[idx + 2] = 0;
                        buf[idx + 3] = (byte)Math.Round(alpha * 255.0);
                    }
                }
            }
        }

        // Forcar preto puro (#000000) e branco puro (#FFFFFF) nos pixels internos nao-azuis
        for (int y = 0; y < h; y++)
        {
            int row = y * stride;
            int yw = y * w;
            for (int x = 0; x < w; x++)
            {
                if (dist[yw + x] != -1) continue;
                int idx = row + x * 4;
                int a = buf[idx + 3];
                if (a == 0) continue;
                int b = buf[idx];
                int g = buf[idx + 1];
                int r = buf[idx + 2];
                if ((b - r) <= 25)
                {
                    if (r < 25 && g < 25 && b < 25)
                    {
                        buf[idx] = 0;
                        buf[idx + 1] = 0;
                        buf[idx + 2] = 0;
                    }
                    else if (r > 235 && g > 235 && b > 235)
                    {
                        buf[idx] = 255;
                        buf[idx + 1] = 255;
                        buf[idx + 2] = 255;
                    }
                }
            }
        }

        int fullMinX = w, fullMaxX = 0, fullMinY = h, fullMaxY = 0;
        int handMinY = h, handMaxY = 0;
        for (int y = 0; y < h; y++)
        {
            int row = y * stride;
            for (int x = 0; x < w; x++)
            {
                int idx = row + x * 4;
                int a = buf[idx + 3];
                if (a > 16)
                {
                    if (x < fullMinX) fullMinX = x;
                    if (x > fullMaxX) fullMaxX = x;
                    if (y < fullMinY) fullMinY = y;
                    if (y > fullMaxY) fullMaxY = y;
                    int b = buf[idx];
                    int r = buf[idx + 2];
                    if ((b - r) > 40)
                    {
                        if (y < handMinY) handMinY = y;
                        if (y > handMaxY) handMaxY = y;
                    }
                }
            }
        }

        SaveBytes(fullBmp, fullData, buf);

        // 3. Construir a versao "quadrado" (sem as maos azuis)
        Bitmap sqBmp = (Bitmap)fullBmp.Clone();
        BitmapData sqData;
        byte[] sqBuf = LoadBytes(sqBmp, out sqData);

        // Linha de referencia limpa na faixa vertical entre >_ e K (0.39 da altura do quadrado), onde nao ha >_, nem K, nem maos!
        int refY = fullMinY + (int)((fullMaxY - fullMinY) * 0.39);
        int sqMinX = w, sqMaxX = 0;
        for (int x = 0; x < w; x++)
        {
            int a = sqBuf[refY * stride + x * 4 + 3];
            if (a > 16)
            {
                if (x < sqMinX) sqMinX = x;
                if (x > sqMaxX) sqMaxX = x;
            }
        }

        // A borda preta externa + anel branco interno tem ~90px de largura; ate sqMinX+145 (esquerda) e a partir de sqMaxX-145 (direita) nao toca no K (que comeca em x=519, ou seja sqMinX+238)
        int innerLeftLimit = sqMinX + 200;
        int innerRightStart = sqMaxX - 200;

        int patchStartY = Math.Max(fullMinY, handMinY - 12);
        int patchEndY = Math.Min(fullMaxY, handMaxY + 12);
        int refRowOffset = refY * stride;
        for (int y = patchStartY; y <= patchEndY; y++)
        {
            int rowOffset = y * stride;
            for (int x = 0; x <= innerLeftLimit; x++)
            {
                int dstIdx = rowOffset + x * 4;
                int srcIdx = refRowOffset + x * 4;
                sqBuf[dstIdx] = sqBuf[srcIdx];
                sqBuf[dstIdx + 1] = sqBuf[srcIdx + 1];
                sqBuf[dstIdx + 2] = sqBuf[srcIdx + 2];
                sqBuf[dstIdx + 3] = sqBuf[srcIdx + 3];
            }
            for (int x = innerRightStart; x < w; x++)
            {
                int dstIdx = rowOffset + x * 4;
                int srcIdx = refRowOffset + x * 4;
                sqBuf[dstIdx] = sqBuf[srcIdx];
                sqBuf[dstIdx + 1] = sqBuf[srcIdx + 1];
                sqBuf[dstIdx + 2] = sqBuf[srcIdx + 2];
                sqBuf[dstIdx + 3] = sqBuf[srcIdx + 3];
            }
        }

        SaveBytes(sqBmp, sqData, sqBuf);

        // 4. Localizar bounding box do K branco para versoes pequenas
        int sqW = sqMaxX - sqMinX + 1;
        int sqH = fullMaxY - fullMinY + 1;
        int promptLeft = sqMinX + (int)(sqW * 0.12);
        int promptRight = sqMaxX - (int)(sqW * 0.12);
        int promptTop = fullMinY + (int)(sqH * 0.10);
        int promptBottom = fullMinY + (int)(sqH * 0.43);

        int kSearchTop = promptBottom + 1;
        int kSearchBottom = fullMaxY - (int)(sqH * 0.10);
        int kMinX = w, kMaxX = 0, kMinY = h, kMaxY = 0;
        for (int y = kSearchTop; y <= kSearchBottom; y++)
        {
            int rowOffset = y * stride;
            for (int x = promptLeft; x <= promptRight; x++)
            {
                int idx = rowOffset + x * 4;
                if (sqBuf[idx] > 128 && sqBuf[idx + 1] > 128 && sqBuf[idx + 2] > 128)
                {
                    if (x < kMinX) kMinX = x;
                    if (x > kMaxX) kMaxX = x;
                    if (y < kMinY) kMinY = y;
                    if (y > kMaxY) kMaxY = y;
                }
            }
        }
        int kW = kMaxX - kMinX + 1;
        int kH = kMaxY - kMinY + 1;
        Bitmap kCrop = new Bitmap(kW, kH, PixelFormat.Format32bppArgb);
        using (Graphics g = Graphics.FromImage(kCrop))
        {
            g.DrawImage(sqBmp, new Rectangle(0, 0, kW, kH), new Rectangle(kMinX, kMinY, kW, kH), GraphicsUnit.Pixel);
        }

        Rectangle fullCropRect = MakeSquareCrop(fullMinX, fullMinY, fullMaxX, fullMaxY, 0.03);
        Rectangle sqCropRect = MakeSquareCrop(sqMinX, fullMinY, sqMaxX, fullMaxY, 0.025);

        // Gerar PNGs do logo completo (512, 256, 128, 64, 48)
        int[] fullSizes = new int[] { 512, 256, 128, 64, 48 };
        Dictionary<int, Bitmap> fullResized = new Dictionary<int, Bitmap>();
        foreach (int sz in fullSizes)
        {
            Bitmap resized = ResizeCrop(fullBmp, fullCropRect, sz);
            fullResized[sz] = resized;
            SaveCleanPng(resized, Path.Combine(outDir, "ketamin-logo-" + sz + ".png"));
        }

        // Gerar PNGs da versao "quadrado" em 128, 64, 48 (com >_ e K)
        int[] sqLargeSizes = new int[] { 128, 64, 48 };
        Dictionary<int, Bitmap> sqResized = new Dictionary<int, Bitmap>();
        foreach (int sz in sqLargeSizes)
        {
            Bitmap resized = ResizeCrop(sqBmp, sqCropRect, sz);
            sqResized[sz] = resized;
            SaveCleanPng(resized, Path.Combine(outDir, "ketamin-square-" + sz + ".png"));
        }

        // Para 32 px: quadrado com >_ e K, com borda preta externa e anel branco interno nitidos
        Bitmap sq32 = RenderCrispSmallSquare(sqBmp, sqCropRect, kCrop, 32, true);
        sqResized[32] = sq32;
        SaveCleanPng(sq32, Path.Combine(outDir, "ketamin-square-32.png"));

        // Para 24, 20 e 16 px: omitir >_ e manter K + borda nitidos e de alto contraste
        int[] sqSizesNoPrompt = new int[] { 24, 20, 16 };
        foreach (int sz in sqSizesNoPrompt)
        {
            Bitmap resized = RenderCrispSmallSquare(sqBmp, sqCropRect, kCrop, sz, false);
            sqResized[sz] = resized;
            SaveCleanPng(resized, Path.Combine(outDir, "ketamin-square-" + sz + ".png"));
        }

        kCrop.Dispose();

        // 5. Variantes do Escudo (bandeja) em 16, 20, 24 e 32 px em 4 estados: green, yellow, red, gray
        int[] traySizes = new int[] { 16, 20, 24, 32 };
        Dictionary<string, Color> statusColors = new Dictionary<string, Color>()
        {
            { "green",  Color.FromArgb(255, 34, 197, 94) },   // #22C55E
            { "yellow", Color.FromArgb(255, 234, 179, 8) },   // #EAB308
            { "red",    Color.FromArgb(255, 239, 68, 68) },   // #EF4444
            { "gray",   Color.FromArgb(255, 156, 163, 175) }  // #9CA3AF
        };

        foreach (int sz in traySizes)
        {
            Bitmap baseSq = sqResized[sz];
            foreach (var kv in statusColors)
            {
                using (Bitmap trayBmp = DrawStatusBadge(baseSq, kv.Value))
                {
                    SaveCleanPng(trayBmp, Path.Combine(outDir, string.Format("ketamin-tray-{0}-{1}.png", kv.Key, sz)));
                }
            }
        }

        // 6. Gerar assets/branding/ketamin.ico com entradas 16, 24, 32, 48, 64, 128 e 256
        int[] icoSizes = new int[] { 16, 24, 32, 48, 64, 128, 256 };
        List<Bitmap> icoBitmaps = new List<Bitmap>();
        foreach (int sz in icoSizes)
        {
            if (sz >= 48)
                icoBitmaps.Add(fullResized[sz]);
            else
                icoBitmaps.Add(sqResized[sz]);
        }
        WriteIcoFile(Path.Combine(outDir, "ketamin.ico"), icoBitmaps);

        foreach (var b in fullResized.Values) b.Dispose();
        foreach (var b in sqResized.Values) b.Dispose();
        sqBmp.Dispose();
        fullBmp.Dispose();

        PaletteInfo info = new PaletteInfo();
        info.BlueR = blueR;
        info.BlueG = blueG;
        info.BlueB = blueB;
        info.BlueHex = string.Format("#{0:X2}{1:X2}{2:X2}", blueR, blueG, blueB);
        info.BlackHex = "#000000";
        info.WhiteHex = "#FFFFFF";
        info.Width = w;
        info.Height = h;
        info.FullBounds = new Rectangle(fullMinX, fullMinY, fullMaxX - fullMinX + 1, fullMaxY - fullMinY + 1);
        info.SquareBounds = new Rectangle(sqMinX, fullMinY, sqW, sqH);
        info.KBounds = new Rectangle(kMinX, kMinY, kW, kH);
        return info;
    }

    private static Bitmap RenderCrispSmallSquare(Bitmap sqBmp, Rectangle sqCropRect, Bitmap kCrop, int sz, bool includePrompt)
    {
        if (includePrompt)
        {
            // Em 32px, usar o quadrado completo com >_ e K, reforçando contraste da borda preta e anel branco
            Bitmap bmp32 = ResizeCrop(sqBmp, sqCropRect, sz);
            SharpenSmallBitmap(bmp32);
            return bmp32;
        }

        // Para <= 24px (24, 20, 16): desenhar o quadrado com borda preta externa nitida (1px),
        // anel branco interno nitido (1px em 16/20, 1.5px em 24), fundo preto puro e o K branco centralizado!
        Bitmap dst = new Bitmap(sz, sz, PixelFormat.Format32bppArgb);
        using (Graphics g = Graphics.FromImage(dst))
        {
            g.Clear(Color.Transparent);
            g.SmoothingMode = SmoothingMode.None;
            g.PixelOffsetMode = PixelOffsetMode.None;

            // Preencher quadrado preto externo com cantos arredondados de 1px
            using (SolidBrush blackBrush = new SolidBrush(Color.FromArgb(255, 0, 0, 0)))
            using (SolidBrush whiteBrush = new SolidBrush(Color.FromArgb(255, 255, 255, 255)))
            {
                // Borda preta externa
                g.FillRectangle(blackBrush, 1, 0, sz - 2, sz);
                g.FillRectangle(blackBrush, 0, 1, sz, sz - 2);

                // Anel branco interno (1px de espessura em 16 e 20; 2px em 24)
                int ringThick = (sz >= 24) ? 2 : 1;
                g.FillRectangle(whiteBrush, 1, 1, sz - 2, sz - 2);
                // Arredondar os 4 cantos externos do anel branco em 1px para acompanhar a curva
                dst.SetPixel(1, 1, Color.FromArgb(255, 0, 0, 0));
                dst.SetPixel(sz - 2, 1, Color.FromArgb(255, 0, 0, 0));
                dst.SetPixel(1, sz - 2, Color.FromArgb(255, 0, 0, 0));
                dst.SetPixel(sz - 2, sz - 2, Color.FromArgb(255, 0, 0, 0));

                // Miolo preto interno
                int innerOffset = 1 + ringThick;
                g.FillRectangle(blackBrush, innerOffset, innerOffset, sz - 2 * innerOffset, sz - 2 * innerOffset);
            }

            // Desenhar o K do logo original centralizado no miolo preto com nitidez maxima
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.SmoothingMode = SmoothingMode.HighQuality;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;

            float targetKH = (sz == 16) ? 9.0f : (sz == 20 ? 11.0f : 13.0f);
            float scale = targetKH / (float)kCrop.Height;
            float targetKW = kCrop.Width * scale;
            float kx = (sz - targetKW) / 2.0f;
            float ky = (sz - targetKH) / 2.0f;
            g.DrawImage(kCrop, new RectangleF(kx, ky, targetKW, targetKH));
        }

        // Aumentar contraste do K branco para nao ficar cinzento em 16/20/24 px
        SharpenWhiteGlyph(dst, (sz >= 24) ? 3 : 2);
        return dst;
    }

    private static void SharpenWhiteGlyph(Bitmap bmp, int innerMargin)
    {
        for (int y = innerMargin; y < bmp.Height - innerMargin; y++)
        {
            for (int x = innerMargin; x < bmp.Width - innerMargin; x++)
            {
                Color c = bmp.GetPixel(x, y);
                int lum = (c.R + c.G + c.B) / 3;
                if (lum > 110)
                {
                    int boosted = Math.Min(255, (int)((lum - 80) * 1.65));
                    bmp.SetPixel(x, y, Color.FromArgb(255, boosted, boosted, boosted));
                }
                else
                {
                    int darkened = Math.Max(0, (int)(lum * 0.5));
                    bmp.SetPixel(x, y, Color.FromArgb(255, darkened, darkened, darkened));
                }
            }
        }
    }

    private static void SharpenSmallBitmap(Bitmap bmp)
    {
        for (int y = 0; y < bmp.Height; y++)
        {
            for (int x = 0; x < bmp.Width; x++)
            {
                Color c = bmp.GetPixel(x, y);
                if (c.A < 20)
                {
                    bmp.SetPixel(x, y, Color.FromArgb(0, 0, 0, 0));
                    continue;
                }
                int lum = (c.R + c.G + c.B) / 3;
                if (c.A > 200)
                {
                    if (lum > 155)
                    {
                        int v = Math.Min(255, (int)(180 + (lum - 155) * 0.75));
                        bmp.SetPixel(x, y, Color.FromArgb(255, v, v, v));
                    }
                    else if (lum < 70)
                    {
                        bmp.SetPixel(x, y, Color.FromArgb(255, 0, 0, 0));
                    }
                }
            }
        }
    }

    private static Rectangle MakeSquareCrop(int minX, int minY, int maxX, int maxY, double padRatio)
    {
        int w = maxX - minX + 1;
        int h = maxY - minY + 1;
        int side = Math.Max(w, h);
        int pad = (int)Math.Round(side * padRatio);
        int totalSide = side + 2 * pad;
        int cx = (minX + maxX) / 2;
        int cy = (minY + maxY) / 2;
        return new Rectangle(cx - totalSide / 2, cy - totalSide / 2, totalSide, totalSide);
    }

    private static Bitmap ResizeCrop(Bitmap src, Rectangle crop, int targetSize)
    {
        // Recortar primeiro em uma imagem quadrada transparente antes de redimensionar para evitar artefatos de TileFlipXY nas bordas
        Bitmap cropped = new Bitmap(crop.Width, crop.Height, PixelFormat.Format32bppArgb);
        using (Graphics g = Graphics.FromImage(cropped))
        {
            g.Clear(Color.Transparent);
            g.DrawImage(src, new Rectangle(0, 0, crop.Width, crop.Height), crop, GraphicsUnit.Pixel);
        }

        Bitmap dst = new Bitmap(targetSize, targetSize, PixelFormat.Format32bppArgb);
        using (Graphics g = Graphics.FromImage(dst))
        {
            g.Clear(Color.Transparent);
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.SmoothingMode = SmoothingMode.HighQuality;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.CompositingQuality = CompositingQuality.HighQuality;

            using (ImageAttributes wrap = new ImageAttributes())
            {
                wrap.SetWrapMode(WrapMode.TileFlipXY);
                g.DrawImage(cropped, new Rectangle(0, 0, targetSize, targetSize), 0, 0, cropped.Width, cropped.Height, GraphicsUnit.Pixel, wrap);
            }
        }
        cropped.Dispose();
        return dst;
    }

    private static Bitmap DrawStatusBadge(Bitmap baseIcon, Color dotColor)
    {
        int sz = baseIcon.Width;
        Bitmap result = (Bitmap)baseIcon.Clone();
        using (Graphics g = Graphics.FromImage(result))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;

            // Bolinha de status no canto inferior direito (~35% do tamanho, com contorno escuro para contraste)
            float dotDiam = Math.Max(5.6f, sz * 0.35f);
            float borderThickness = Math.Max(1.2f, sz * 0.075f);
            float outerDiam = dotDiam + 2.0f * borderThickness;

            float outerX = sz - outerDiam;
            float outerY = sz - outerDiam;
            float innerX = outerX + borderThickness;
            float innerY = outerY + borderThickness;

            using (SolidBrush borderBrush = new SolidBrush(Color.FromArgb(255, 0, 0, 0)))
            {
                g.FillEllipse(borderBrush, outerX, outerY, outerDiam, outerDiam);
            }
            using (SolidBrush fillBrush = new SolidBrush(dotColor))
            {
                g.FillEllipse(fillBrush, innerX, innerY, dotDiam, dotDiam);
            }
        }
        return result;
    }

    private static byte[] BitmapToIcoDib(Bitmap bmp)
    {
        int w = bmp.Width;
        int h = bmp.Height;
        int andStride = ((w + 31) / 32) * 4;
        int xorSize = w * h * 4;
        int andSize = andStride * h;

        BitmapData data;
        byte[] buf = LoadBytes(bmp, out data);
        int stride = data.Stride;

        using (MemoryStream ms = new MemoryStream())
        using (BinaryWriter bw = new BinaryWriter(ms))
        {
            bw.Write((uint)40);
            bw.Write((int)w);
            bw.Write((int)(h * 2));
            bw.Write((ushort)1);
            bw.Write((ushort)32);
            bw.Write((uint)0);
            bw.Write((uint)(xorSize + andSize));
            bw.Write((int)0);
            bw.Write((int)0);
            bw.Write((uint)0);
            bw.Write((uint)0);

            for (int y = h - 1; y >= 0; y--)
            {
                int row = y * stride;
                for (int x = 0; x < w; x++)
                {
                    int idx = row + x * 4;
                    bw.Write(buf[idx]);     // B
                    bw.Write(buf[idx + 1]); // G
                    bw.Write(buf[idx + 2]); // R
                    bw.Write(buf[idx + 3]); // A
                }
            }

            byte[] andRow = new byte[andStride];
            for (int y = h - 1; y >= 0; y--)
            {
                Array.Clear(andRow, 0, andStride);
                int row = y * stride;
                for (int x = 0; x < w; x++)
                {
                    byte a = buf[row + x * 4 + 3];
                    if (a == 0)
                    {
                        andRow[x >> 3] |= (byte)(0x80 >> (x & 7));
                    }
                }
                bw.Write(andRow);
            }

            bmp.UnlockBits(data);
            return ms.ToArray();
        }
    }

    private static void WriteIcoFile(string icoPath, List<Bitmap> bitmaps)
    {
        List<byte[]> payloads = new List<byte[]>();
        foreach (Bitmap bmp in bitmaps)
        {
            if (bmp.Width == 256)
            {
                using (MemoryStream ms = new MemoryStream())
                {
                    bmp.Save(ms, ImageFormat.Png);
                    payloads.Add(StripPngMetadata(ms.ToArray()));
                }
            }
            else
            {
                payloads.Add(BitmapToIcoDib(bmp));
            }
        }

        using (FileStream fs = new FileStream(icoPath, FileMode.Create, FileAccess.Write))
        using (BinaryWriter bw = new BinaryWriter(fs))
        {
            bw.Write((ushort)0);
            bw.Write((ushort)1);
            bw.Write((ushort)bitmaps.Count);

            uint offset = (uint)(6 + bitmaps.Count * 16);
            for (int i = 0; i < bitmaps.Count; i++)
            {
                int sz = bitmaps[i].Width;
                byte bDim = (sz >= 256) ? (byte)0 : (byte)sz;
                bw.Write(bDim);
                bw.Write(bDim);
                bw.Write((byte)0);
                bw.Write((byte)0);
                bw.Write((ushort)1);
                bw.Write((ushort)32);
                bw.Write((uint)payloads[i].Length);
                bw.Write(offset);
                offset += (uint)payloads[i].Length;
            }

            for (int i = 0; i < payloads.Count; i++)
            {
                bw.Write(payloads[i]);
            }
        }
    }
}
"@

$info = [KetaminIconGenerator]::ProcessAll($targetOriginal, $brandingDir)
Write-Output ("Dimensoes originais: {0}x{1}" -f $info.Width, $info.Height)
Write-Output ("Paleta extraida: Preto={0} | Branco={1} | Azul das maos={2} (RGB {3},{4},{5})" -f $info.BlackHex, $info.WhiteHex, $info.BlueHex, $info.BlueR, $info.BlueG, $info.BlueB)
Write-Output ("FullBounds={0} | SquareBounds={1} | KBounds={2}" -f $info.FullBounds, $info.SquareBounds, $info.KBounds)
