# Codes on pages that may only be looked at

When somebody may only look at a document, no file leaves the server: they see pages as pictures. A screen can still be photographed.
So every page carries a code of 12 letters, such as TRFU-KFXR-CHKA, large and faint across the page and once in the line below it.
When a photo or screenshot of the page turns up and is handed in, the code leads to the log entry that says who was shown the page, and when.

## What it is worth
- **A lead, not proof.** Whoever has seen the page can copy its code onto another picture, and whoever runs the server can make any code.
- **Hard to guess.** The code is a keyed hash (HMAC with SHA-384) of the number of the log entry. Without the server's key nobody can work out the
  code of somebody else's view.
- **Hits by accident are computed, not hoped for.** What was read counts as a code only when the chance that a code nobody showed fits it
  as well, added up over all codes given out and all places in the text, is below 1 in 10,000 for each text.
- **It can be removed.** Cutting it off, painting over it or using a scanner app that whitens the paper takes it away.
- When the log entry is erased, or its keeping time is over, its code leads nowhere.

## How often it is found
Measured on 23 December 2026 with `scripts/screencode_experiment.py`: 8 pages for each kind, among 10,000 codes given out. **The photos are
simulated** (the coloured stripes of a screen, blur, tilt, uneven light, a camera's noise, JPEG). No real phone, screen or printer was used, and the settings were chosen while
looking at pictures of these kinds. So expect less in practice.

| Picture that is handed in | code found |
|---|---|
| screenshot | 8 of 8 |
| screenshot sent by a chat (1,600 pixels, JPEG quality 70) | 8 of 8 |
| piece of a screenshot, 800 × 600 | 7 of 8 |
| piece of a screenshot, 600 × 400 | 3 of 8 |
| photo of the whole page, 1,900 pixels high on the screen | 8 of 8 |
| photo of the whole page, 1,000 pixels high on the screen | 8 of 8 |
| photo of a piece of the page | 6 of 8 |
| the same photo sent by a chat | 6 of 8 |
| the same photo through a scanner app | 0 of 8 |
| print and scan | 8 of 8 |

No picture led to a wrong code. Reading a picture took up to 17 seconds and needs [Tesseract](https://github.com/tesseract-ocr/tesseract)
on the server. Without it, or when the picture is too poor, somebody can read the code and type it under **Hand in a copy**. Letters they
cannot read may be typed as `?`.

## Screenshots
- **Windows:** the desktop app asks Windows to leave the window out of screenshots and recordings.
- **Android:** the app does the same, and the page is missing from the list of recent apps too.
- **macOS, Linux and the browser:** there is no such switch the app could use. The browser page only hides itself when it is not the window in use.
- **A camera** is never stopped by any of this.
