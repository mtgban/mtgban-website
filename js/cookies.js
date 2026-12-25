// Search preferences are shared by /search and /sealed, and the custom
// buylist is set up on /upload but priced into /search too; the display
// currency and the sales velocity's marketplace apply everywhere. Other browser
// preferences belong to owner, the path of the page that reads them, or
// the current page's first path segment when no owner is named.
function routePath() {
    const match = window.location.pathname.match(/^\/[^/]+/);
    return match ? match[0] : '/';
}

function cookiePath(cname, owner) {
    if (cname.startsWith('Search') || cname.startsWith('MobileSearch') || cname.startsWith('UploadCustom') || cname.startsWith('Display') || cname.startsWith('Admin') || cname === 'SalesVelocityMarket') {
        return '/';
    }
    return owner || routePath();
}

function writeCookie(cname, cvalue, exdays, path) {
    const d = new Date();
    d.setTime(d.getTime() + (exdays*24*60*60*1000));

    // Delete cookie if no data
    if (cvalue == '') {
        d.setTime(Date.now());
    }
    
    let expires = "expires="+ d.toUTCString();
    document.cookie = cname + "=" + cvalue + ";" + expires + ";path=" + path + ";SameSite=Strict";
}

function setCookie(cname, cvalue, exdays, owner) {
    const path = cookiePath(cname, owner);
    writeCookie(cname, cvalue, exdays, path);

    // Expire the copies at the other paths, a legacy root one or one an
    // older build left at the page it was saved on, so two values with one
    // name are never sent.
    ['/', routePath()].forEach(function (other, i, all) {
        if (other !== path && all.indexOf(other) === i) {
            writeCookie(cname, '', 0, other);
        }
    });
}

function getCookie(cname) {
    let name = cname + "=";
    let ca = document.cookie.split(';');
    for(let i = 0; i <ca.length; i++) {
        let c = ca[i];
        while (c.charAt(0) == ' ') {
            c = c.substring(1);
        }
        if (c.indexOf(name) == 0) {
            const value = c.substring(name.length, c.length);
            // Settings are stored as typed, so a value may hold a bare "%"
            try { return decodeURIComponent(value); } catch (e) { return value; }
        }
    }
    return "";
}

// favoritesPriceQuery is /data/prices/'s query for the store each side of a
// favorite reads: the reader's preferred store, or empty for the best prices.
function favoritesPriceQuery() {
    const q = [];
    const seller = getCookie('SearchSellersPriority');
    const vendor = getCookie('SearchVendorsPriority');
    if (seller) q.push('seller=' + encodeURIComponent(seller));
    if (vendor) q.push('vendor=' + encodeURIComponent(vendor));
    return q.length ? '?' + q.join('&') : '';
}
