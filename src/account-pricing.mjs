// Both publisher and Bazaar validate the same plan order, limits and entitlements.
// Pass a throwing assertion. Only these public fields belong in the price book.
export function accountPolicy(a, check) {
  check(a && Array.isArray(a.plans) && a.plans.length === 5);
  const number = (v, max) => Number.isSafeInteger(v) && v > 0 && v <= max;
  const { extraPearls, pearlPrice, extraMB, storagePrice } = a;
  check(number(extraPearls, 100000) && number(extraMB, 1000000) &&
    number(pearlPrice, 10000000) && number(storagePrice, 10000000));
  if (a.cpuHour !== undefined) check(number(a.cpuHour, 1000000));
  const plans = a.plans.map((p, index) => {
    check(p && typeof p === "object");
    const { id, name, month, year, pearls, storageMB, discountBps, runtimeBps, allLicenses, aiCredits } = p;
    check(id === ["payg", "starter", "indie", "pro", "ultra"][index] &&
      name === ["Pay-as-you-go", "Starter", "Indie", "Pro", "Ultra"][index]);
    check(number(storageMB, 100000000) && allLicenses === (index === 4));
    check(aiCredits === 0 || number(aiCredits, 10000000));
    if (index > 0) check(index === 4 ? aiCredits === a.plans[index - 1].aiCredits :
      aiCredits >= a.plans[index - 1].aiCredits);
    check(index >= 3 ? pearls === null : number(pearls, 1000000));
    if (index === 0) {
      check([month, year, discountBps, runtimeBps].every(v => v === 0));
    } else {
      const prev = a.plans[index - 1];
      check(number(month, 10000000) && number(year, 10000000) && month < year && year <= 12 * month &&
        month > prev.month && year > prev.year && storageMB > prev.storageMB &&
        (pearls === null || pearls > prev.pearls) && number(discountBps, 9500) && (runtimeBps === 0 || number(runtimeBps, 9500)));
      check((allLicenses ? discountBps === prev.discountBps : discountBps > prev.discountBps) &&
        (index === 1 ? runtimeBps >= prev.runtimeBps : runtimeBps > prev.runtimeBps));
    }
    return { id, name, month, year, pearls, storageMB, discountBps, runtimeBps, allLicenses, aiCredits };
  });
  return { plans, extraPearls, pearlPrice, extraMB, storagePrice, ...(a.cpuHour ? { cpuHour: a.cpuHour } : {}) };
}
