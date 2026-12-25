/* v3 の皮の頁の動き（yorozu-plans DESIGN.md 4.2・SCREEN.md 1.1「v3 の頁」）。計算にはかかわらない。
   正本は youheioonuki.github.io の tools/common/v3/screen-v3.js。各ツールの screen-v3.js はその写し（tools/sync-common.mjs で配る。手で直さない）
   - ScreenV3.num(id, 字, 単位): 答えの数字を書く。字の数で大きさの段を決める（7 字まで・8〜9 字・10 字以上・数字でない）
   - ScreenV3.word(id, 語か日付): 答えが額でない頁の、語 1 つ・日付 1 つを書く。全角 5 字の幅まで（加入の対象・12月23日）は数字と同じ大きさ、8 字までは 1 段小さく
   - ScreenV3.bar(id, [額, 額]): 帯の幅を本当の割合にする。2 つ目の字はいつも帯の下、1 つ目の字は入らない時だけ下へ出す（is-out）
   - ScreenV3.example(id, 真偽): 人が触っていない例の値の欄に印を付ける・外す（単位の隣に「例」、数字はうすい字）
   - ScreenV3.others(入力, 触っていない入力, [[道, …], …], 答えの関数): 条件の 1 行に名前の出ない欄に人が入れた値が、答えを変えている時の「・ほか N 項目」（D2119）。無ければ空の字
   - ScreenV3.sync(): つまみ（<input type="range" data-for="数字の箱の id">）を、数字の箱の今の値に合わせる。画面が箱に値を書いた後に呼ぶ
   - つまみを動かすと、箱に値を入れて input を出す（detail は 'slide'。画面はこの時だけ、待たずに計算し直す）
   - 頭の探す窓: 触った時に初めて、トップと同じ一覧（/search-index.json）と script（/top-find.js・/top.js）を読む。それまで何も読まない */
(function (root) {
  'use strict';
  function lenOf(t) { return /^[約−-]?[\d,.]+$/.test(t) ? (t.length <= 7 ? 's' : t.length <= 9 ? 'm' : 'l') : 't'; }
  function wordLen(t) { return t.replace(/\D/g, '').length * 0.6 + t.replace(/\d/g, '').length <= 5 ? 'w' : 't'; }   // 全角の字を 1、数字を 0.6 と数えた幅

  // 条件の 1 行の末尾（yorozu-plans D2119）。groups は欄のまとまり（折りたたみ 1 つ、または必須の欄の 1 行）ごとの、入力の中の道（'spouse.amount'）
  // N は、そのまとまりだけを触っていない値に戻すと答えが替わるまとまりの数。1 つずつでは替わらず、全部を戻すと替わる時は、入れたまとまりの数
  function at(o, path) { return path.split('.').reduce(function (x, k) { return x === undefined || x === null ? undefined : x[k]; }, o); }
  function others(state, base, groups, answer) {
    var same = function (a, b) { return JSON.stringify(a) === JSON.stringify(b); };
    var put = groups.filter(function (g) { return g.some(function (p) { return !same(at(state, p), at(base, p)); }); });
    if (!put.length) return '';
    var now = answer(state);
    var changes = function (list) {
      var s = JSON.parse(JSON.stringify(state));
      list.forEach(function (g) {
        g.forEach(function (p) {
          var ks = p.split('.'), last = ks.pop(), box = ks.length ? at(s, ks.join('.')) : s, v = at(base, p);
          if (box) box[last] = v === undefined ? undefined : JSON.parse(JSON.stringify(v));
        });
      });
      return !same(answer(s), now);
    };
    var n = put.filter(function (g) { return changes([g]); }).length || (put.length > 1 && changes(put) ? put.length : 0);
    return n ? '・ほか\u00a0' + n + '\u00a0項目' : '';
  }
  var api = { lenOf: lenOf, wordLen: wordLen, others: others };
  root.ScreenV3 = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof document === 'undefined') return;

  api.num = function (id, text, unit) {
    var e = document.getElementById(id), box = e.parentNode, u = box.querySelector('small');
    if (e.textContent !== text) e.textContent = text;
    box.setAttribute('data-len', lenOf(text));
    u.textContent = lenOf(text) === 't' ? '' : unit;
  };

  api.word = function (id, text) {
    var e = document.getElementById(id), box = e.parentNode;
    if (e.textContent !== text) e.textContent = text;
    box.setAttribute('data-len', wordLen(text));
    box.querySelector('small').textContent = '';
  };

  var bars = {};
  function place(id) {
    var e = document.getElementById(id), v = bars[id], sum = v[0] + v[1], a = e.children[0];
    a.style.flex = v[0] + ' 1 0';
    e.children[1].style.flex = v[1] + ' 1 0';
    a.classList.remove('is-out');
    e.classList.remove('is-two');
    a.classList.toggle('is-out', a.firstElementChild.offsetWidth > e.clientWidth * v[0] / sum);
    e.classList.toggle('is-two', a.classList.contains('is-out') && a.firstElementChild.offsetWidth + e.children[1].firstElementChild.offsetWidth + 12 > e.clientWidth);
  }
  api.bar = function (id, values) { bars[id] = values; place(id); };
  root.addEventListener('resize', function () { Object.keys(bars).forEach(place); });

  api.example = function (id, on) {
    var b = document.getElementById(id), v = b.closest('.v3-v'), host = v ? v.querySelector('i') : b.parentNode, m = document.getElementById(id + '-ex');
    if (!!m === on) return;
    var d = (b.getAttribute('aria-describedby') || '').split(' ').filter(function (x) { return x && x !== id + '-ex'; });
    if (on) {
      m = document.createElement('span');
      m.id = id + '-ex'; m.className = 'v3-ex'; m.textContent = '例';
      host.appendChild(m);
      d.push(m.id);
    } else host.removeChild(m);
    if (d.length) b.setAttribute('aria-describedby', d.join(' ')); else b.removeAttribute('aria-describedby');
    b.classList.toggle('is-ex', on);
  };

  // 紙: 何も入れていない「くわしく」は、名と「なし」の 1 行だけにする。空の日付・年月の欄は出さない（is-blank）
  function none() {
    Array.prototype.forEach.call(document.querySelectorAll('.v3-tool input:is([type="date"], [type="month"])'), function (b) { b.classList.toggle('is-blank', !b.value); });
    Array.prototype.forEach.call(document.querySelectorAll('.v3-opt'), function (d) {
      var s = d.querySelector('.opt-state');
      d.classList.toggle('is-none', !!s && /^(入力なし|なし|変わらない|直接入れる|0 人)$/.test(s.textContent.trim()));
    });
  }
  root.addEventListener('beforeprint', none);
  root.matchMedia('print').addEventListener('change', none);

  var sliders = Array.prototype.slice.call(document.querySelectorAll('input[type="range"][data-for]'));
  function boxOf(s) { return document.getElementById(s.getAttribute('data-for')); }
  api.sync = function () { sliders.forEach(function (s) { if (s !== document.activeElement || s.value !== boxOf(s).value) s.value = boxOf(s).value || s.min; }); };
  sliders.forEach(function (s) {
    s.addEventListener('input', function (e) {
      e.stopPropagation();
      var b = boxOf(s);
      b.value = s.value;
      b.dispatchEvent(new CustomEvent('input', { bubbles: true, detail: 'slide' }));
    });
  });
  document.addEventListener('input', function (e) { if (e.target.type === 'number') api.sync(); });
  // 数字の箱は、触ったら全部を選ぶ（例の値の上に、そのまま自分の値を打てる）
  Array.prototype.forEach.call(document.querySelectorAll('.v3-v input[type="number"]'), function (b) {
    b.addEventListener('focus', function () { b.select(); });
  });

  // 内訳の行: 広い幅では開いて出す（SCREEN 1.1。960px 以下は畳む）
  var wide = root.matchMedia('(min-width: 961px)');
  function rows() { Array.prototype.forEach.call(document.querySelectorAll('.v3-rows'), function (d) { d.open = wide.matches; }); }
  rows();
  wide.addEventListener('change', rows);

  // 上端に貼り付く数字: キーボードで見える範囲が下へずれる端末（iOS）では、その分だけ下げる
  var vv = root.visualViewport;
  if (vv) {
    var pin = function () { document.documentElement.style.setProperty('--v3-top', (vv.scale > 1 ? 0 : Math.max(0, vv.offsetTop)) + 'px'); };
    vv.addEventListener('resize', pin);
    vv.addEventListener('scroll', pin);
  }

  // 頭の探す窓
  var box = document.querySelector('.yt-search[data-lazy]');
  if (!box) return;
  var input = box.querySelector('input'), go = box.querySelector('.yt-go'), state = 0, want = false;
  function script(src) {
    return new Promise(function (ok, ng) { var s = document.createElement('script'); s.src = src; s.onload = ok; s.onerror = ng; document.body.appendChild(s); });
  }
  function load() {
    if (state) return;
    state = 1;
    fetch('/search-index.json').then(function (r) { if (!r.ok) throw new Error(r.status); return r.text(); }).then(function (t) {
      var j = document.createElement('script');
      j.type = 'application/json'; j.id = 'yt-index'; j.textContent = t;
      document.body.appendChild(j);
      return script('/top-find.js');
    }).then(function () { return script('/top.js'); }).then(function () {
      state = 2;
      if (input.value) input.dispatchEvent(new Event('input', { bubbles: true }));
      if (want) go.click();
    }).catch(function () { state = 0; if (want) location.href = '/'; });
  }
  box.addEventListener('focusin', load);
  box.addEventListener('pointerenter', load);
  // 読み終わる前に押したら、読み終わった時に 1 回だけ探す
  go.addEventListener('click', function () { if (state !== 2) { want = true; load(); } });
  input.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !e.isComposing && e.keyCode !== 229 && state !== 2) { e.preventDefault(); want = true; load(); } });
})(typeof window !== 'undefined' ? window : globalThis);
