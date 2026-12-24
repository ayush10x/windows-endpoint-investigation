"""Replay the same exact image predicate across the requested inventory."""
from src.input import image, interval, utc
from queries.process_link import identifiers, visible


def covered(case, host, event_id, start, end, cutoff):
    bounds = case['coverage'][host].get(str(event_id))
    if bounds is None or cutoff < end:
        return False
    sensor_start, sensor_end = interval(*bounds)
    return sensor_start <= start and end <= sensor_end


def scope(case, rows, child, start, end, cutoff):
    selected = visible(rows, start, end, cutoff, case['export_id'])
    indicator = child['image_normalized'] if child else None
    population = []
    for host in sorted(case['hosts']):
        observed = [row for row in selected if row['Computer'] == host]
        matches = [row for row in observed if indicator and row['EventID'] == 1
                   and row['image_normalized'] == indicator]
        unknown_image = any(row['EventID'] == 1 and row['image_normalized'] is None for row in observed)
        full = covered(case, host, 1, start, end, cutoff)
        classification = 'match' if matches else 'nonmatch' if full and indicator and not unknown_image else 'unknown'
        population.append(dict(host=host, classification=classification, process_coverage=full,
                               observed=bool(observed), evidence_ids=identifiers(matches),
                               missing_image_fields=unknown_image))
    counts = {key: sum(row['classification'] == key for row in population)
              for key in ('match', 'nonmatch', 'unknown')}
    return dict(query='scope/v1', indicator_type='normalized-image-path', indicator=indicator,
                original_image=child.get('Image') if child else None, cutoff_utc=utc(cutoff),
                window_start_utc=utc(start), window_end_utc=utc(end), requested=len(population),
                observed=sum(row['observed'] for row in population),
                fully_covered=sum(row['process_coverage'] for row in population), counts=counts, hosts=population)
