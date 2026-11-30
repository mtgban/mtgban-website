// The display currency for prices built in the browser. The code comes from
// the DisplayCurrency cookie; the rates from window.BAN_CURRENCY on online
// pages, which keep a copy in localStorage for the offline shell. An online
// page sets it null before the server has rates, and then shows dollars.
// Mirrors internal/currency: the table, the dollar fallback, "€ 12.34".
(function (root) {
    'use strict';

    var UNITS = {
        USD: {symbol: '$', decimals: 2},
        CAD: {symbol: 'C$', decimals: 2},
        EUR: {symbol: '€', decimals: 2},
        GBP: {symbol: '£', decimals: 2},
        JPY: {symbol: '¥', decimals: 0}
    };
    var COOKIE = 'DisplayCurrency';
    var RATES_KEY = 'mtgban_currency_rates';
    var DOLLARS = {code: 'USD', symbol: '$', decimals: 2, rate: 1};

    function storedClient() {
        try {
            var o = JSON.parse(localStorage.getItem(RATES_KEY));
            return o && typeof o.rates === 'object' ? o : null;
        } catch (e) {
            return null;
        }
    }

    function client() {
        var c = root.BAN_CURRENCY;
        if (c === undefined) return storedClient();
        if (c && typeof c.rates === 'object') {
            try { localStorage.setItem(RATES_KEY, JSON.stringify(c)); } catch (e) {}
            return c;
        }
        return null;
    }

    // resolve mirrors currency.Resolve: an unknown code, or one with no
    // usable rate, shows dollars.
    function resolve(code, c) {
        code = String(code || '').toUpperCase();
        var unit = UNITS[code];
        if (!unit) return DOLLARS;
        var rate = code === 'USD' ? 1 : c && c.rates && Number(c.rates[code]);
        if (!(rate > 0) || !isFinite(rate)) return DOLLARS;
        return {code: code, symbol: unit.symbol, decimals: unit.decimals, rate: rate};
    }

    var code = typeof getCookie === 'function' ? getCookie(COOKIE) : '';
    var display = resolve(code, client());

    function amt(usd) {
        return (Number(usd) * display.rate).toFixed(display.decimals);
    }

    // niceStep rounds a tick spacing up to 1, 2 or 5 times a power of ten.
    function niceStep(raw) {
        var mag = Math.pow(10, Math.floor(Math.log10(raw)));
        var f = raw / mag;
        return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * mag;
    }

    // axisTicks is a Chart.js afterBuildTicks: it moves a dollar axis's
    // ticks to round amounts in the display currency, as many as Chart.js
    // placed.
    function axisTicks(axis) {
        var r = display.rate;
        if (r === 1 || !axis.ticks || axis.ticks.length < 2 || !(axis.max > axis.min)) return;
        var min = axis.min * r, max = axis.max * r;
        var step = niceStep((max - min) / (axis.ticks.length - 1));
        var first = Math.ceil(min / step);
        var ticks = [];
        for (var i = first; i * step <= max + step * 1e-9; i++) ticks.push({value: i * step / r});
        axis.ticks = ticks;
    }

    root.BanCurrency = {
        code: function () { return display.code; },
        cur: function () { return display.symbol; },
        rate: function () { return display.rate; },
        amt: amt,
        money: function (usd) { return display.symbol + ' ' + amt(usd); },
        axisTicks: axisTicks,
        resolve: resolve,
        units: UNITS
    };
})(typeof window !== 'undefined' ? window : self);
