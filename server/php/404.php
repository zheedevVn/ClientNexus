<?php
// NexusKing/server/404.php
// Custom Multiverse 404 Error Page

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

http_response_code(404);

nk_render_head('404 — Dimension Not Found · NexusKing', 'The requested route could not be located in the NexusKing portal.');
nk_render_public_nav();
?>
<style>
/* From Uiverse.io by Praashoo7 - https://uiverse.io/Praashoo7/fat-horse-65
   MIT License, Copyright (c) Praashoo7 (Prashant) */
.nk-tv-stage {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 24px 16px 48px;
  min-height: calc(100dvh - 140px);
  text-align: center;
}
.nk-tv-wrap {
  position: relative;
  isolation: isolate;
  display: flex;
  align-items: center;
  justify-content: center;
  width: 30em;
  max-width: 100%;
  height: 25em;
  font-size: clamp(9.5px, 2.6vw, 15px);
  margin: 0 auto 12px;
}
.nk-tv-main {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  margin-top: 2em;
}
.nk-tv-antenna {
  position: relative;
  width: 5em;
  height: 5em;
  border-radius: 50%;
  border: 2px solid black;
  background-color: #f27405;
  margin-bottom: -6em;
  margin-left: 0em;
  z-index: -1;
}
.nk-tv-antenna-shadow {
  position: absolute;
  background-color: transparent;
  width: 50px;
  height: 56px;
  margin-left: 1.68em;
  border-radius: 45%;
  transform: rotate(140deg);
  border: 4px solid transparent;
  box-shadow: inset 0px 16px #a85103, inset 0px 16px 1px 1px #a85103;
}
.nk-tv-antenna::after {
  content: "";
  position: absolute;
  margin-top: -9.4em;
  margin-left: 0.4em;
  transform: rotate(-25deg);
  width: 1em;
  height: 0.5em;
  border-radius: 50%;
  background-color: #f69e50;
}
.nk-tv-antenna::before {
  content: "";
  position: absolute;
  margin-top: 0.2em;
  margin-left: 1.25em;
  transform: rotate(-20deg);
  width: 1.5em;
  height: 0.8em;
  border-radius: 50%;
  background-color: #f69e50;
}
.nk-tv-a1 {
  position: relative;
  top: -102%;
  left: -130%;
  width: 12em;
  height: 5.5em;
  border-radius: 50px;
  background-image: linear-gradient(#171717, #171717, #353535, #353535, #171717);
  transform: rotate(-29deg);
  clip-path: polygon(50% 0%, 49% 100%, 52% 100%);
}
.nk-tv-a1d {
  position: relative;
  top: -211%;
  left: -35%;
  transform: rotate(45deg);
  width: 0.5em;
  height: 0.5em;
  border-radius: 50%;
  border: 2px solid black;
  background-color: #979797;
  z-index: 99;
}
.nk-tv-a2 {
  position: relative;
  top: -210%;
  left: -10%;
  width: 12em;
  height: 4em;
  border-radius: 50px;
  background-color: #171717;
  background-image: linear-gradient(#171717, #171717, #353535, #353535, #171717);
  margin-right: 5em;
  clip-path: polygon(47% 0, 47% 0, 34% 34%, 54% 25%, 32% 100%, 29% 96%, 49% 32%, 30% 38%);
  transform: rotate(-8deg);
}
.nk-tv-a2d {
  position: relative;
  top: -294%;
  left: 94%;
  width: 0.5em;
  height: 0.5em;
  border-radius: 50%;
  border: 2px solid black;
  background-color: #979797;
  z-index: 99;
}
.nk-tv-notfound {
  background-color: black;
  padding-left: 0.3em;
  padding-right: 0.3em;
  font-size: 0.75em;
  color: white;
  letter-spacing: 0;
  border-radius: 5px;
  z-index: 10;
}
.nk-tv-box {
  position: relative;
  width: 17em;
  height: 9em;
  margin-top: 3em;
  border-radius: 15px;
  background-color: #d36604;
  display: flex;
  justify-content: center;
  border: 2px solid #1d0e01;
  box-shadow: inset 0.2em 0.2em #e69635;
}
.nk-tv-box::after {
  content: "";
  position: absolute;
  width: 17em;
  height: 9em;
  border-radius: 15px;
  background:
    repeating-radial-gradient(#d36604 0 0.0001%, #00000070 0 0.0002%) 50% 0/2500px 2500px,
    repeating-conic-gradient(#d36604 0 0.0001%, #00000070 0 0.0002%) 60% 60%/2500px 2500px;
  background-blend-mode: difference;
  opacity: 0.09;
  pointer-events: none;
}
.nk-tv-curve {
  position: absolute;
  margin-top: 0.25em;
  margin-left: -0.25em;
  height: 12px;
  width: 12px;
}
.nk-tv-display {
  display: flex;
  align-items: center;
  align-self: center;
  justify-content: center;
  border-radius: 15px;
  box-shadow: 3.5px 3.5px 0px #e69635;
}
.nk-tv-screen-out { width: auto; height: auto; border-radius: 10px; }
.nk-tv-screen-out1 {
  width: 11em;
  height: 7.75em;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 10px;
}
.nk-tv-screen {
  width: 13em;
  height: 7.85em;
  font-family: "Space Grotesk", Montserrat, sans-serif;
  border: 2px solid #1d0e01;
  background:
    repeating-radial-gradient(#000 0 0.0001%, #ffffff 0 0.0002%) 50% 0/2500px 2500px,
    repeating-conic-gradient(#000 0 0.0001%, #ffffff 0 0.0002%) 60% 60%/2500px 2500px;
  background-blend-mode: difference;
  animation: nkTvStatic 0.2s infinite alternate;
  border-radius: 10px;
  z-index: 99;
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: bold;
  color: #252525;
  letter-spacing: 0.15em;
  text-align: center;
}
.nk-tv-screen-m {
  width: 13em;
  height: 7.85em;
  position: relative;
  font-family: "Space Grotesk", Montserrat, sans-serif;
  background: linear-gradient(
    to right,
    #002fc6 0%, #002bb2 14.2857%,
    #3a3a3a 14.2857%, #303030 28.5714%,
    #ff0afe 28.5714%, #f500f4 42.8571%,
    #6c6c6c 42.8571%, #626262 57.1429%,
    #0affd9 57.1429%, #00f5ce 71.4286%,
    #3a3a3a 71.4286%, #303030 85.7143%,
    white 85.7143%, #fafafa 100%
  );
  border-radius: 10px;
  border: 2px solid black;
  z-index: 99;
  display: flex;
  align-items: center;
  justify-content: center;
  font-weight: bold;
  color: #252525;
  letter-spacing: 0.15em;
  text-align: center;
  overflow: hidden;
}
.nk-tv-screen-m:before,
.nk-tv-screen-m:after {
  content: "";
  position: absolute;
  left: 0;
  z-index: 1;
  width: 100%;
}
.nk-tv-screen-m:before {
  top: 0;
  height: 68.4783%;
  background: linear-gradient(
    to right,
    white 0%, #fafafa 14.2857%,
    #ffe60a 14.2857%, #f5dc00 28.5714%,
    #0affd9 28.5714%, #00f5ce 42.8571%,
    #10ea00 42.8571%, #0ed600 57.1429%,
    #ff0afe 57.1429%, #f500f4 71.4286%,
    #ed0014 71.4286%, #d90012 85.7143%,
    #002fc6 85.7143%, #002bb2 100%
  );
}
.nk-tv-screen-m:after {
  bottom: 0;
  height: 21.7391%;
  background: linear-gradient(
    to right,
    #006c6b 0%, #005857 16.6667%,
    white 16.6667%, #fafafa 33.3333%,
    #001b75 33.3333%, #001761 50%,
    #6c6c6c 50%, #626262 66.6667%,
    #929292 66.6667%, #888888 83.3333%,
    #3a3a3a 83.3333%, #303030 100%
  );
}
@keyframes nkTvStatic {
  100% { background-position: 50% 0, 60% 50%; }
}
.nk-tv-lines { display: flex; column-gap: 0.1em; align-self: flex-end; }
.nk-tv-l1, .nk-tv-l3 { width: 2px; height: 0.5em; background-color: black; border-radius: 25px 25px 0 0; margin-top: 0.5em; }
.nk-tv-l2 { flex-grow: 1; width: 2px; height: 1em; background-color: black; border-radius: 25px 25px 0 0; }
.nk-tv-btns {
  width: 4.25em;
  align-self: center;
  height: 8em;
  background-color: #e69635;
  border: 2px solid #1d0e01;
  padding: 0.6em;
  border-radius: 10px;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-direction: column;
  row-gap: 0.75em;
  box-shadow: 3px 3px 0px #e69635;
}
.nk-tv-b1 {
  position: relative;
  width: 1.65em;
  height: 1.65em;
  border-radius: 50%;
  background-color: #7f5934;
  border: 2px solid black;
  box-shadow: inset 2px 2px 1px #b49577, -2px 0px #513721, -2px 0px 0px 1px black;
}
.nk-tv-b1::before { content: ""; position: absolute; margin-top: 1em; margin-left: 0.5em; transform: rotate(47deg); border-radius: 5px; width: 0.1em; height: 0.4em; background-color: #000000; }
.nk-tv-b1::after { content: ""; position: absolute; margin-top: 0.9em; margin-left: 0.8em; transform: rotate(47deg); border-radius: 5px; width: 0.1em; height: 0.55em; background-color: #000000; }
.nk-tv-b1 div { content: ""; position: absolute; margin-top: -0.1em; margin-left: 0.65em; transform: rotate(45deg); width: 0.15em; height: 1.5em; background-color: #000000; }
.nk-tv-b2 {
  position: relative;
  width: 1.65em;
  height: 1.65em;
  border-radius: 50%;
  background-color: #7f5934;
  border: 2px solid black;
  box-shadow: inset 2px 2px 1px #b49577, -2px 0px #513721, -2px 0px 0px 1px black;
}
.nk-tv-b2::before { content: ""; position: absolute; margin-top: 1.05em; margin-left: 0.8em; transform: rotate(-45deg); border-radius: 5px; width: 0.15em; height: 0.4em; background-color: #000000; }
.nk-tv-b2::after { content: ""; position: absolute; margin-top: -0.1em; margin-left: 0.65em; transform: rotate(-45deg); width: 0.15em; height: 1.5em; background-color: #000000; }
.nk-tv-speakers { display: flex; flex-direction: column; row-gap: 0.5em; }
.nk-tv-g1 { display: flex; column-gap: 0.25em; }
.nk-tv-g11, .nk-tv-g12, .nk-tv-g13 { width: 0.65em; height: 0.65em; border-radius: 50%; background-color: #7f5934; border: 2px solid black; box-shadow: inset 1.25px 1.25px 1px #b49577; }
.nk-tv-g { width: auto; height: 2px; background-color: #171717; }
.nk-tv-bottom { position: relative; width: 100%; height: auto; display: flex; align-items: center; justify-content: center; column-gap: 8.7em; }
.nk-tv-base1, .nk-tv-base2 { height: 1em; width: 2em; border: 2px solid #171717; background-color: #4d4d4d; margin-top: -0.15em; z-index: -1; }
.nk-tv-base3 { position: absolute; height: 0.15em; width: 17.5em; background-color: #171717; margin-top: 0.8em; }
.nk-tv-404 {
  position: absolute;
  display: flex;
  flex-direction: row;
  column-gap: 6em;
  z-index: -5;
  margin-bottom: 2em;
  align-items: center;
  justify-content: center;
  opacity: 0.28;
  color: rgba(255, 255, 255, 0.35);
  font-family: "Space Grotesk", Montserrat, sans-serif;
  font-weight: 800;
  pointer-events: none;
}
.nk-tv-404-1, .nk-tv-404-2, .nk-tv-404-3 { transform: scaleY(24.5) scaleX(9); }
@media only screen and (max-width: 1024px) {
  .nk-tv-screen-m { display: flex; }
  .nk-tv-screen { display: none; }
}
@media only screen and (min-width: 1025px) {
  .nk-tv-screen { display: flex; }
  .nk-tv-screen-m { display: none; }
}
</style>
<main>
  <div class="nk-tv-stage">
    <div class="nk-tv-wrap">
      <div class="nk-tv-main">
        <div class="nk-tv-antenna">
          <div class="nk-tv-antenna-shadow"></div>
          <div class="nk-tv-a1"></div>
          <div class="nk-tv-a1d"></div>
          <div class="nk-tv-a2"></div>
          <div class="nk-tv-a2d"></div>
          <div class="nk-tv-a-base"></div>
        </div>
        <div class="nk-tv-box">
          <div class="nk-tv-cruve">
            <svg class="nk-tv-curve" version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 189.929 189.929">
              <path d="M70.343,70.343c-30.554,30.553-44.806,72.7-39.102,115.635l-29.738,3.951C-5.442,137.659,11.917,86.34,49.129,49.13 C86.34,11.918,137.664-5.445,189.928,1.502l-3.95,29.738C143.041,25.54,100.895,39.789,70.343,70.343z"></path>
            </svg>
          </div>
          <div class="nk-tv-display">
            <div class="nk-tv-screen-out">
              <div class="nk-tv-screen-out1">
                <div class="nk-tv-screen">
                  <span class="nk-tv-notfound"> NOT FOUND</span>
                </div>
                <div class="nk-tv-screen-m">
                  <span class="nk-tv-notfound"> NOT FOUND</span>
                </div>
              </div>
            </div>
          </div>
          <div class="nk-tv-lines">
            <div class="nk-tv-l1"></div>
            <div class="nk-tv-l2"></div>
            <div class="nk-tv-l3"></div>
          </div>
          <div class="nk-tv-btns">
            <div class="nk-tv-b1"><div></div></div>
            <div class="nk-tv-b2"></div>
            <div class="nk-tv-speakers">
              <div class="nk-tv-g1">
                <div class="nk-tv-g11"></div>
                <div class="nk-tv-g12"></div>
                <div class="nk-tv-g13"></div>
              </div>
              <div class="nk-tv-g"></div>
              <div class="nk-tv-g"></div>
            </div>
          </div>
        </div>
        <div class="nk-tv-bottom">
          <div class="nk-tv-base1"></div>
          <div class="nk-tv-base2"></div>
          <div class="nk-tv-base3"></div>
        </div>
      </div>
      <div class="nk-tv-404">
        <div class="nk-tv-404-1">4</div>
        <div class="nk-tv-404-2">0</div>
        <div class="nk-tv-404-3">4</div>
      </div>
    </div>

    <h1 style="font-size:22px;margin-bottom:8px;">Dimension Not Found</h1>
    <p style="font-size:13.5px;color:var(--muted);max-width:400px;margin:0 auto 22px;">
      The portal route you requested does not exist, has been relocated, or is restricted in this sector.
    </p>
    <div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap;">
      <a href="/" class="btn"><span>Back to Overview</span></a>
      <a href="/client/download" class="btn btn-outline"><span>Client Downloads</span></a>
      <?php if ($current_user): ?>
        <a href="/client/user/dashboard" class="btn btn-outline">Open Console</a>
      <?php else: ?>
        <a href="/client/auth/login" class="btn btn-outline">Sign In</a>
      <?php endif; ?>
    </div>
  </div>
</main>
<?php
nk_render_public_footer();
