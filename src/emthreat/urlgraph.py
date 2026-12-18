'''
URLGraph is a class that takes in a 2D array of url paths
with a key:value pair showing the most common directories by count.

The build_graph function generates a bar graph showing the
occurrences of each url path and saves it to an image file.
'''
import matplotlib

# Render without a display so the graph works on headless machines and servers.
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


class URLGraph:
    def __init__(self, urls, count):
        self.urls = urls
        self.count = count

    def build_graph(self, output_path="emthreat_graph.png"):
        '''Draw the top `count` URL paths as a bar graph and save it to output_path.

        Returns the path written, or None if there was nothing to draw.
        '''
        top_urls = sorted(self.urls, key=lambda row: row[1], reverse=True)[:self.count]
        if not top_urls:
            return None

        # Highest count at the top.
        top_urls = list(reversed(top_urls))
        labels = [str(url[0]) for url in top_urls]
        counts = [url[1] for url in top_urls]

        fig, ax = plt.subplots(figsize=(12, max(3, 0.5 * len(top_urls) + 1.5)))
        positions = range(len(top_urls))
        ax.barh(positions, counts, height=0.8)
        ax.set_yticks(list(positions))
        ax.set_yticklabels(labels)
        ax.set_ylabel('URL path pattern')
        ax.set_xlabel('Distinct domains')
        ax.set_title('Phishing Threats by URL Path')
        fig.tight_layout()
        fig.savefig(output_path, dpi=150)
        plt.close(fig)
        return output_path
