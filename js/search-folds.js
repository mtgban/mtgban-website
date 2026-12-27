// The folds of Last Sold, Sales and the eBay block (css/search-rows.css): a
// "Hide" ends the rows it folds away, and Safari has no scroll anchoring, so
// closing one there leaves the reader that many rows further down the page.
// This brings the fold's line back into view, and does nothing where it still is.
(function () {
    var FOLDS = '.sales-more, .sales-more-grades, .ebay-more';

    function onToggle(e) {
        var fold = e.target;
        if (!fold.matches(FOLDS) || fold.open) return;
        fold.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }

    // A toggle event does not bubble.
    if (typeof document !== 'undefined') document.addEventListener('toggle', onToggle, true);

    self.SearchFolds = { onToggle: onToggle };
})();
